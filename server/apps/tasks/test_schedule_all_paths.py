"""Every dispatch path keeps the task definition's schedule window and retries (#112).

A definition's ``schedule.window`` is what holds a task until the maintenance
window the operator set, and ``on_failure.retry`` is what makes a failed step
try again. Both live in three Task columns, so whoever creates the row has to
fill them — and before #112 only the manual deploy and a task-kind rollout did.
A scheduled automation ran a 02:00-04:00 task the moment it fired, and no
playbook step ever retried.

``task_schedule`` is now the single place those columns are derived, and this
file asserts every path against the row it wrote (the manual deploy included,
with its TOTP confirmation stubbed as the other deploy tests in this app stub
it)."""
import uuid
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

def make_host(name=None, tags=None):
    return Host.objects.create(hostname=name or f"h-{uuid.uuid4().hex[:6]}",
                               mode=Host.Mode.MANAGED, status=Host.Status.ONLINE,
                               tags=tags or [], agent_token=uuid.uuid4().hex)


def assert_carries(case, task):
    case.assertEqual(task.schedule, SCHEDULE)
    case.assertEqual(task.max_retries, ATTEMPTS)
    case.assertEqual(task.retry_delay_seconds, DELAY_SECONDS)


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
