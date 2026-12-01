"""Every dispatch path keeps the task definition's schedule window and retries (#112).

A definition's ``schedule.window`` is what holds a task until the maintenance
window the operator set, and ``on_failure.retry`` is what makes a failed step
try again. Both live in three Task columns, so whoever creates the row has to
fill them — and before #112 only the manual deploy and a task-kind rollout did.
A scheduled automation ran a 02:00-04:00 task the moment it fired, and no
playbook step ever retried.

``task_schedule`` is now the single place those columns are derived, and this
file holds that from both ends: every path is asserted against the row it wrote
(the manual deploy included, with its TOTP confirmation stubbed as the other
deploy tests in this app stub it), and a source sweep over ``server/apps`` keeps
that list of paths shut — no sixth place deriving the columns, none of the five
deriving them somewhere its row cannot see, and nobody importing the helper and
setting its answer aside."""
import ast
import importlib
import pathlib
import uuid
from os.path import commonpath
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.automations.engine import run_automation
from apps.automations.models import Automation
from apps.hosts.models import Host
from apps.playbooks.models import Playbook, PlaybookStep
from apps.tasks.dispatch import build_playbook_steps, create_chain, task_schedule
from apps.tasks.models import PatchWave, Task, TaskDefinition, TaskRun
from apps.tasks.spec import parse_and_validate

SCHEDULE = {"window": {"start_hour": 2, "start_minute": 0, "end_hour": 4,
                       "end_minute": 0, "days": [1, 2, 3]}}
ATTEMPTS = 3
DELAY_SECONDS = 120

# check_service, not run_command: an action the registry calls high risk makes
# every path below stop at its own high-risk gate long before it writes a row.
WINDOWED = f"""
name: Nightly reindex
risk: low
schedule:
  window:
    start_hour: {SCHEDULE["window"]["start_hour"]}
    start_minute: {SCHEDULE["window"]["start_minute"]}
    end_hour: {SCHEDULE["window"]["end_hour"]}
    end_minute: {SCHEDULE["window"]["end_minute"]}
    days: [{", ".join(str(d) for d in SCHEDULE["window"]["days"])}]
on_failure:
  retry:
    attempts: {ATTEMPTS}
    delay_seconds: {DELAY_SECONDS}
actions:
  - id: check
    type: check_service
    params:
      service_name: cron
"""

_APPS_ROOT = pathlib.Path(__file__).resolve().parent.parent  # server/apps

#: Where the schedule columns are derived, and the module every path takes the
#: helper from. ``dispatch`` defines it and uses it for a playbook's steps; the
#: other four import it from there.
DISPATCH_PACKAGE = "apps.tasks.dispatch"
DERIVING_PATHS = ("apps.tasks.dispatch", "apps.tasks.views.deploy",
                  "apps.tasks.rollout", "apps.automations.engine",
                  "apps.policies.run")
IMPORTING_PATHS = DERIVING_PATHS[1:]


def make_host(name=None, tags=None):
    return Host.objects.create(hostname=name or f"h-{uuid.uuid4().hex[:6]}",
                               mode=Host.Mode.MANAGED, status=Host.Status.ONLINE,
                               tags=tags or [], agent_token=uuid.uuid4().hex)


def assert_carries(case, task):
    case.assertEqual(task.schedule, SCHEDULE)
    case.assertEqual(task.max_retries, ATTEMPTS)
    case.assertEqual(task.retry_delay_seconds, DELAY_SECONDS)


# --- reading the source of the dispatch paths --------------------------------
# These paths import inside the function that uses them (an import cycle sits
# between tasks, automations and policies), so a module attribute is not a
# reliable thing to look at; the file's syntax tree is.

def _module_of_file(path: pathlib.Path) -> str:
    """The dotted module a file in the apps tree is — including the top-level
    ``apps`` every app uses to name itself."""
    parts = ["apps", *path.resolve().relative_to(_APPS_ROOT).parts]
    parts[-1] = path.stem
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _module_of(module) -> str:
    return _module_of_file(pathlib.Path(module.__file__))


def _source(module) -> str:
    origin = pathlib.Path(module.__file__).resolve()
    if not origin.is_file():
        raise AssertionError(f"{module.__name__} has no source file to read")
    return origin.read_text(encoding="utf-8")


def _tree(module) -> ast.Module:
    # An unparseable file raises rather than being skipped: a path the sweep
    # cannot read must not quietly look like one that stopped calling the helper.
    return ast.parse(_source(module), filename=str(pathlib.Path(module.__file__)))


def _is_task_manager(node: ast.AST) -> bool:
    """Whether an attribute access hangs off the ``Task`` model."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return isinstance(node, ast.Name) and node.id == "Task"


def relative_origin(module, node: ast.ImportFrom) -> str:
    """The absolute module a ``from … import`` names, resolving its dots against
    the importing module's own package."""
    if node.level == 0:
        return node.module or ""
    own_package = _module_of(module).split(".")[:-1]
    base = own_package[:len(own_package) - (node.level - 1)]
    return ".".join([*base, *(node.module or "").split(".")])


def imports_from(module, package: str) -> set[str]:
    """What *module* imports out of *package*, under whichever name it binds."""
    found: set[str] = set()
    for node in ast.walk(_tree(module)):
        if isinstance(node, ast.ImportFrom) and relative_origin(module, node) == package:
            found.update(alias.asname or alias.name for alias in node.names)
    return found


def called_names(*modules) -> dict[str, set[str]]:
    """For each module's dotted name, the plain names it calls somewhere."""
    return {
        _module_of(module): {node.func.id for node in ast.walk(_tree(module))
                             if isinstance(node, ast.Call)
                             and isinstance(node.func, ast.Name)}
        for module in modules}


def call_sites(name: str) -> dict[str, list[int]]:
    """Every file under the apps tree that calls *name*, with its line numbers.

    Reading every app's source is how we learn nobody *else* derives these
    columns: a call in a sixth module is a new path building the schedule its
    own way."""
    sites: dict[str, list[int]] = {}
    for path in sorted(_APPS_ROOT.rglob("*.py")):
        if "migrations" in path.parts or "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        lines = sorted(node.lineno for node in ast.walk(tree)
                       if isinstance(node, ast.Call)
                       and getattr(node.func, "id", "") == name)
        if lines:
            sites[_module_of_file(path)] = lines
    return sites


def task_rows(tree_or_body) -> list[int]:
    """Line numbers where a ``Task.objects.create`` happens."""
    return sorted(node.lineno for node in ast.walk(tree_or_body)
                  if isinstance(node, ast.Call)
                  and getattr(node.func, "attr", "") == "create"
                  and _is_task_manager(node.func.value))


class TaskScheduleTests(TestCase):
    def test_task_schedule_defaults(self):
        self.assertEqual(task_schedule({}), {"schedule": {}, "max_retries": 0,
                                             "retry_delay_seconds": 0})

    def test_a_spec_with_an_empty_window_and_no_retry_block(self):
        self.assertEqual(task_schedule({"schedule": {}, "on_failure": {}}),
                         {"schedule": {}, "max_retries": 0, "retry_delay_seconds": 0})

    def test_the_yaml_window_and_retry_are_the_task_columns(self):
        self.assertEqual(task_schedule(parse_and_validate(WINDOWED)),
                         {"schedule": SCHEDULE, "max_retries": ATTEMPTS,
                          "retry_delay_seconds": DELAY_SECONDS})


class ScheduleAndRetryDispatchTests(TestCase):
    """One definition, every path that was missing the columns."""

    def setUp(self):
        self.user = get_user_model().objects.create_user("dispatch", password="x")
        self.spec = parse_and_validate(WINDOWED)
        self.definition = TaskDefinition.objects.create(
            owner=self.user, name=self.spec["name"], yaml_source=WINDOWED,
            parsed_spec=self.spec)

    def wave_ladder(self, *names):
        """Two enabled waves — one tagged *names[0]*, one *names[1]* — with no
        soak between them. A wave with no tags matches no host by design, so a
        ladder that dispatches anything has to have its rungs tagged."""
        PatchWave.objects.create(name=names[0], order=1, tags=[names[0]],
                                 validation_hours=0)
        PatchWave.objects.create(name=names[1], order=2, tags=[names[1]],
                                 validation_hours=0)

    def test_task_automation_copies_schedule_and_retry(self):
        automation = Automation.objects.create(
            name="nightly", trigger="schedule", cron_hour="2",
            action_kind="task", task_definition=self.definition,
            target="all", created_by=self.user)
        host = make_host("auto-box")
        why: list[str] = []
        self.assertEqual(run_automation(automation, why=why), 1, why)
        assert_carries(self, Task.objects.get(host=host, action="_script"))

    def test_playbook_chain_copies_each_steps_schedule_and_retry(self):
        # Two steps on the same definition, so `built` is a list of 5-tuples and
        # the created rows can be matched to their step one by one.
        other = TaskDefinition.objects.create(
            owner=self.user, name="Second check", yaml_source=WINDOWED.replace(
                "Nightly reindex", "Second check"), parsed_spec=self.spec)
        playbook = Playbook.objects.create(name="Overnight", created_by=self.user,
                                           auto_enroll=False)
        PlaybookStep.objects.create(playbook=playbook, definition=self.definition,
                                    order=0)
        PlaybookStep.objects.create(playbook=playbook, definition=other, order=1)
        host = make_host("chain-box")
        run = TaskRun.objects.create(definition=self.definition,
                                     name_snapshot=self.definition.name,
                                     requested_by=self.user, host_count=1,
                                     step_count=2, state=TaskRun.State.RUNNING)
        built = build_playbook_steps(playbook, user=self.user)
        self.assertEqual(len(built), 2)
        chain = create_chain(run, host, built, requested_by=self.user,
                             label="Overnight")
        self.assertEqual(len(chain), 2)
        for task, (step, _params, _risk, _expires, sched) in zip(chain, built):
            self.assertEqual(task.step_ref, step.step_id)
            assert_carries(self, task)
            # What create_chain unpacked out of this step's built tuple is what
            # landed on the row.
            self.assertEqual(task.schedule, sched["schedule"])
            self.assertEqual(task.max_retries, sched["max_retries"])

    def test_policy_run_copies_schedule_and_retry(self):
        # The definition keeps its own window and retries; the policy adds only
        # its window-end expiry. Imported here because a source checkout may not
        # have the policies app at all.
        from apps.policies.run import dispatch_to_hosts
        from apps.policies.test_drift import make_host as make_policy_host
        from apps.policies.test_run import make_policy

        host = make_policy_host("policy-box")
        policy = make_policy(window_hours=3)
        run = dispatch_to_hosts(policy, self.definition, [host], user=self.user)
        self.assertIsNotNone(run)
        assert_carries(self, Task.objects.get(run=run))

    def test_the_task_rollout_copies_schedule_and_retry(self):
        # Two waves: starting a rollout dispatches wave 1, and completing its
        # tasks advances it to wave 2. Both dispatches carry the columns.
        from apps.tasks.rollout import evaluate_rollout, start_rollout

        self.wave_ladder("canary", "broad")
        first = make_host("rollout-1", tags=["canary"])
        second = make_host("rollout-2", tags=["broad"])
        rollout = start_rollout(self.definition, user=self.user)

        wave_one = list(Task.objects.filter(run__rollout=rollout))
        self.assertEqual([t.host_id for t in wave_one], [first.pk])
        for task in wave_one:
            assert_carries(self, task)
            task.state = Task.State.COMPLETED
            task.completed_at = now()
            task.save()

        evaluate_rollout(rollout)
        rollout.refresh_from_db()
        self.assertEqual(rollout.current_wave.name, "broad", rollout.state)
        wave_two = [t for t in Task.objects.filter(run__rollout=rollout)
                    if t.pk not in {x.pk for x in wave_one}]
        self.assertEqual([t.host_id for t in wave_two], [second.pk])
        for task in wave_two:
            assert_carries(self, task)


class ManualDeployScheduleTests(TestCase):
    """The path #112 says already worked — pinned so it cannot quietly regress."""

    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username="sched-op", password="pw")
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client.force_login(self.user)
        self.host = Host.objects.create(hostname="deploy-box",
                                        agent_token="tok-deploybox0123456789ab",
                                        status=Host.Status.ONLINE,
                                        mode=Host.Mode.FULL_CONTROL)
        spec = parse_and_validate(WINDOWED)
        self.definition = TaskDefinition.objects.create(
            owner=self.user, name=spec["name"], yaml_source=WINDOWED,
            parsed_spec=spec)

    def test_manual_deploy_copies_schedule_and_retry(self):
        # A signed task runs as root, so the deploy view wants a TOTP code
        # before it writes anything; the confirmation check is stubbed exactly
        # as the other deploy tests in this app stub it.
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            resp = self.client.post(
                f"/api/v1/tasks/definitions/{self.definition.id}/deploy/",
                {"host_ids": [str(self.host.id)], "totp": "123456"},
                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        assert_carries(self, Task.objects.get(host=self.host))


class CopiedColumnsTakeEffectTests(TestCase):
    """What the three columns are for — so a path copying junk cannot pass.

    Copying them matters because the check-in dispatcher holds a task outside
    its window, and because a failed step is re-queued after the policy's delay.
    Both driven off a real chain built from the definition above."""

    def setUp(self):
        self.user = get_user_model().objects.create_user("behaves", password="x")
        self.spec = parse_and_validate(WINDOWED)
        self.definition = TaskDefinition.objects.create(
            owner=self.user, name=self.spec["name"], yaml_source=WINDOWED,
            parsed_spec=self.spec)
        playbook = Playbook.objects.create(name="Overnight", created_by=self.user,
                                           auto_enroll=False)
        PlaybookStep.objects.create(playbook=playbook, definition=self.definition,
                                    order=0)
        self.host = make_host("behaves-box")
        self.run = TaskRun.objects.create(
            definition=self.definition, name_snapshot=self.definition.name,
            requested_by=self.user, host_count=1, step_count=1,
            state=TaskRun.State.RUNNING)
        built = build_playbook_steps(playbook, user=self.user)
        self.task = create_chain(self.run, self.host, built,
                                 requested_by=self.user, label="Overnight")[0]

    def test_the_window_the_row_carries_holds_it_outside_02_to_04(self):
        # The same predicate the check-in dispatcher applies to a pending task.
        # Days 1-3 are Tuesday through Thursday, so both edges and both ways out
        # are what matter here.
        from apps.tasks.spec import schedule_window_active

        self.assertTrue(schedule_window_active(self.task.schedule, weekday=1,
                                               hour=2, minute=30))
        self.assertTrue(schedule_window_active(self.task.schedule, weekday=3,
                                               hour=4, minute=59))
        self.assertFalse(schedule_window_active(self.task.schedule, weekday=1,
                                                hour=11, minute=0),
                         "a 02:00-04:00 window would have let a mid-morning "
                         "check-in take the task")
        self.assertFalse(schedule_window_active(self.task.schedule, weekday=5,
                                                hour=3, minute=0))

    def test_a_failed_step_is_held_for_the_policies_delay_before_its_retry(self):
        # The retry walk is _advance_run_sequence's; an agent reporting over HTTP
        # only wraps it. Driving the function keeps the clock in this test — a
        # real agent would be back inside the 120 s delay at best, and reporting
        # also re-signs and re-releases, which is not what is under test.
        from apps.tasks.views import _advance_run_sequence

        self._fail()
        for attempt in (1, 2, 3):
            _advance_run_sequence(self._current())
            task = self._current()
            self.assertEqual(task.retry_count, attempt,
                             f"attempt {attempt} was not retried")
            self.assertEqual(task.state, Task.State.PENDING)
            self.assertIsNotNone(task.not_before)
            held = (task.not_before - now()).total_seconds()
            self.assertLess(abs(held - DELAY_SECONDS), 60,
                            f"retry {attempt} scheduled in {held:.0f}s, not the "
                            f"defined {DELAY_SECONDS}s")
            task.state = Task.State.FAILED
            task.completed_at = now()
            task.save(update_fields=["state", "completed_at"])

        _advance_run_sequence(self._current())
        self.task.refresh_from_db()
        self.assertEqual(self.task.state, Task.State.FAILED,
                         f"the step retried past its {ATTEMPTS} attempts")
        # A single-task chain closes as failed once its last attempt is used up.
        self.assertEqual(TaskRun.objects.get(pk=self.run.pk).state,
                         TaskRun.State.FAILED)

    def _fail(self):
        self.task.state = Task.State.FAILED
        self.task.completed_at = now()
        self.task.save(update_fields=["state", "completed_at"])

    def _current(self):
        # _advance_run_sequence reads the row it is handed: give it a fresh one.
        return Task.objects.get(pk=self.task.pk)


class DispatchPathTests(TestCase):
    """Who derives the schedule columns, and nobody else.

    ``DERIVING_PATHS`` is every place a Task's schedule and retry columns come
    from; each one is covered above by a row it wrote. What that cannot catch is
    the shape of the fix regressing — a path deriving the columns where its row
    cannot see them, a sixth path joining quietly, or one importing the helper
    and dropping its answer — so those are read off the source here."""

    #: Per path: the function that writes its Task rows, and where those rows'
    #: schedule comes from when not derived in that same function (a named
    #: builder whose tuples carry it).
    WRITING_FUNCTIONS = (
        ("apps.tasks.dispatch", "create_chain", "build_playbook_steps"),
        ("apps.tasks.views.deploy", "definition_deploy", None),
        ("apps.tasks.rollout", "_dispatch_wave", None),
        ("apps.automations.engine", "_run_automation", "_build_for"),
        ("apps.policies.run", "dispatch_to_hosts", None))

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.modules = {name: importlib.import_module(name)
                       for name in sorted(DERIVING_PATHS)}
        cls.calls = called_names(*cls.modules.values())
        # This file's own calls are not a dispatch path; the sweep names it, and
        # every other name it finds is one.
        cls.sites = {name: lines for name, lines
                     in call_sites("task_schedule").items()
                     if name != __name__}

    def _functions(self, module, name: str) -> list[ast.FunctionDef]:
        """Every function of this name in the module, nested ones included — a
        row can be written by a closure inside the dispatch function."""
        return [node for node in ast.walk(_tree(module))
                if isinstance(node, ast.FunctionDef) and node.name == name]

    def test_only_the_dispatch_paths_derive_these_columns(self):
        self.assertEqual(set(self.sites), set(DERIVING_PATHS))
        # The sweep has to have read all five files and every path has to call
        # the helper: an import with no call, or a file skipped by the walk,
        # shows up here rather than as a silent pass.
        for name in DERIVING_PATHS:
            with self.subTest(path=name):
                self.assertIn(name, self.sites, "the sweep missed this path")
                self.assertIn("task_schedule", self.calls[name],
                              "this path no longer calls the helper")

    def test_the_paths_are_modules_in_this_apps_tree(self):
        # The sweep and the read below are only as good as these paths being
        # plain modules of server/apps. __file__ also rules out a namespace
        # package, whose empty stub would read as "calls nothing" and pass every
        # assertion in this class.
        for name, module in self.modules.items():
            with self.subTest(path=name):
                self.assertIsNotNone(getattr(module, "__file__", None),
                                     f"{name} is a namespace package, not a module")
                origin = pathlib.Path(module.__file__).resolve()
                # commonpath returns a str: both sides are compared as one.
                self.assertEqual(
                    str(_APPS_ROOT),
                    commonpath([str(_APPS_ROOT), str(origin)]),
                    f"{name} resolves outside {_APPS_ROOT}")

    def test_the_source_reads_found_real_code(self):
        # A module read as empty text would satisfy every "it calls X" below.
        # Every path resolves its definition's spec through dispatch, so that
        # call proves the file was actually parsed.
        for name in DERIVING_PATHS:
            with self.subTest(path=name):
                self.assertIn("resolve_task_spec", self.calls[name])

    def test_the_name_they_call_is_the_shared_helper(self):
        # Each importing path takes the helper from dispatch. An import of the
        # same name from elsewhere — a copy, or a shim quietly returning {} —
        # would satisfy the call check above and reproduce the bug exactly.
        for name in IMPORTING_PATHS:
            with self.subTest(path=name):
                self.assertIn(
                    "task_schedule", imports_from(self.modules[name], DISPATCH_PACKAGE),
                    f"{name} no longer takes task_schedule from {DISPATCH_PACKAGE}")

    def test_each_path_derives_them_where_its_row_is_written(self):
        for name, writing, producing in self.WRITING_FUNCTIONS:
            with self.subTest(path=f"{name}.{writing}"):
                module = self.modules[name]
                writer = self._functions(module, writing)
                self.assertTrue(writer, f"{name}.{writing} is gone")
                # Only this path's own rows: a module may create tasks for other
                # paths too (dispatch builds chains as well as single tasks).
                writes = [line for body in writer for line in task_rows(body)]
                self.assertTrue(writes, f"{name}.{writing} writes no Task row")
                derived = sorted(
                    node.lineno for body in self._functions(module, writing)
                    for node in ast.walk(body)
                    if isinstance(node, ast.Call)
                    and getattr(node.func, "id", "") == "task_schedule")
                if derived:
                    # Derived early enough that the create beside it can carry
                    # it... and actually carried: each row spreads **kwargs — the
                    # only way a helper's answer reaches the columns.
                    for body in writer:
                        for line in task_rows(body):
                            late = [c for c in derived if c > line]
                            self.assertFalse(
                                late, f"{name}.{writing} derives the schedule at "
                                      f"{late}, after writing rows at {line}")
                        carried = [node.lineno for node in ast.walk(body)
                                   if isinstance(node, ast.Call)
                                   and getattr(node.func, "attr", "") == "create"
                                   and _is_task_manager(node.func.value)
                                   and any(k.arg is None and isinstance(k.value, ast.Name)
                                           and k.value.id == "sched"
                                           for k in node.keywords)]
                        self.assertEqual(sorted(carried), sorted(task_rows(body)),
                                         f"{name}.{writing} writes Task rows that do "
                                         f"not carry the derived schedule kwargs")
                    continue
                # Nothing local derives them, so they arrive from a builder —
                # which then has to derive them itself. A path that simply
                # stopped lands here with producing=None and fails outright.
                self.assertIsNotNone(
                    producing, f"{name}.{writing} writes Task rows without "
                               f"deriving their schedule and retry columns")
                from_builder = sorted(
                    node.lineno for body in self._functions(module, producing)
                    for node in ast.walk(body)
                    if isinstance(node, ast.Call)
                    and getattr(node.func, "id", "") == "task_schedule")
                self.assertTrue(from_builder,
                                f"{name}.{producing} no longer derives the columns")

    def test_no_path_imports_the_helper_and_sets_its_answer_aside(self):
        # Importing task_schedule without calling it is the same bug in a hat:
        # nothing reaches the row. Every import of it sits at or above one of
        # the call lines the sweep found in that file.
        for name, sites in sorted(self.sites.items()):
            with self.subTest(path=name):
                imported = [node.lineno for node in ast.walk(_tree(self.modules[name]))
                            if isinstance(node, ast.ImportFrom)
                            and any(a.name == "task_schedule" for a in node.names)]
                self.assertTrue(all(any(line <= call for call in sites)
                                    for line in imported),
                                f"{name} imports task_schedule at {imported} but "
                                f"calls it only at {sites}")

    def test_the_rollout_and_deploy_paths_do_not_recompute_them_locally(self):
        # Both spelled the derivation out beside their own Task.objects.create;
        # that is what let them disagree with each other and with everything
        # else in the first place, so neither gets to start again.
        for name in ("apps.tasks.rollout", "apps.tasks.views.deploy"):
            with self.subTest(path=name):
                source = _source(self.modules[name])
                self.assertNotIn('get("attempts"', source)
                self.assertNotIn("retry_cfg", source)
                self.assertNotIn("schedule_snapshot", source)
