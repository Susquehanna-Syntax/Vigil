"""Every place code crosses site scope, pinned (S1 phase 04a).

``Model.objects.unscoped(reason="...")`` and ``scoping.system(reason="...")``
are the only ways past a SiteScopedManager. This test finds each one in the
server tree and compares it with CROSSINGS, exactly: adding a crossing means
adding it here, where a reviewer sees it. The reason must be a string literal
so it can be read without running the code.
"""
import ast
from pathlib import Path

from django.test import SimpleTestCase

SERVER = Path(__file__).resolve().parent.parent

#: "relative/path.py" -> sorted reasons of the crossings in that file.
CROSSINGS: dict[str, list[str]] = {
    'apps/baselines/tasks.py': ['background job: configuration baselines are checked, and drift fixed, on their own schedules'],
    'apps/backups/views.py': ["backup report: the job's own token is the access control"],
    'apps/agentprofiles/redeem_views.py': ['agent install: a one-time profile token is the access control'],
    'apps/agentprofiles/views.py': ['agent profile names are unique across the install'],
    'apps/alerts/device_alerts.py': ["device alert evaluation: every site's devices are polled by their own site's pollers"],
    'apps/alerts/tasks.py': ['background job: acknowledgements expire on every site',
                             "background job: agent versions are checked for every site's hosts",
                             "background job: alert rules are evaluated for every site's hosts",
                             "background job: backup jobs are checked for every site's hosts",
                             "background job: device alerts are evaluated for every site's devices",
                             "background job: disk health is checked for every site's hosts",
                             'background job: escalation steps run for every site\'s alerts',
                             "background job: every site's silent hosts are marked offline",
                             "background job: image updates are checked for every site's hosts",
                              "background job: one host's version alerts after its agent changed version",
                              "background job: retention prunes every site's alerts",
                              "background job: retention prunes every site's metrics",
                              "background job: security requirements are checked for every site's hosts",
                              "background job: service requirements are evaluated for every site's hosts",
                              "background job: the agent support window is checked for every site's hosts",
                              'background job: unacknowledged alerts are re-notified on every site',
                              "background job: warranty dates are checked for every site's hosts"],
    'apps/alerts/slack_actions.py': ['Slack acknowledge button, signature checked against the channel',
                                     'Slack acknowledge: finding the channel whose signing secret signed this click',
                                     "Slack acknowledge: the channel's signing secret is the access control"],
    'apps/automations/engine.py': ['automation events fire install-wide, whoever raised them'],
    'apps/automations/tasks.py': ['background job: a scheduled automation fires, bounded by its own reach'],
    'apps/catalog/tasks.py': ['background job: the package catalog is install-wide'],
    'apps/compliance/tasks.py': ["background job: the weekly CIS benchmark scan covers every site's hosts"],
    'apps/escrow/tasks.py': ['background job: recovery-key collection runs across every site'],
    'apps/sshkeys/tasks.py': ["background job: SSH key sets are applied to every site's hosts"],
    'apps/localadmin/tasks.py': ["background job: local admin passwords are changed for every site's hosts"],
    'apps/instance/config.py': ['setting change: beat re-syncs on every site'],
    'apps/instance/tasks.py': ['background job: a backup covers the whole install',
                               'background job: an upgrade wave covers the whole install'],
    'vigil/metrics_endpoint.py': ['Prometheus scrape: no person is behind it; the bearer token is the access control'],
    'vigil/health_view.py': ['instance health: the counts are install-wide'],
    'apps/hosts/discovery.py': ["agent check-in: this poller's own scan answer",
                                "agent check-in: this poller's own scans, whichever site made it"],
    'apps/hosts/enrollment.py': ["re-enrolment moves the machine's own history onto its surviving row",
                                 're-enrolment: the same machine is matched across every site'],
    'apps/hosts/logtail.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/hosts/tasks.py': ['background job: directory import is install-wide',
                            'background job: the weekly warranty sweep is install-wide',
                            'background job: warranty lookup covers any host'],
    'apps/hosts/views/discovery.py': ["discovery cap: a poller's waiting scans, whoever "
                                      'queued them'],
    'apps/hosts/views/_common.py': ['tag delete guard: a tag is install-wide',
                                    'tag rename: tags are install-wide',
                                    'tag rename: tags are install-wide',
                                    'tag rename: tags are install-wide'],
    'apps/hosts/views/agent.py': ['agent API: the caller is a host, authenticated by its agent token',
                                  'agent enrolment: a new host registers with no user'],
    'apps/licensing/tasks.py': ['background job: the licence is install-wide'],
    'apps/logs/rules.py': ["agent API: the ship decision spans every site's rules"],
    'apps/logs/tasks.py': ["background job: a log review reads every site's lines",
                           "background job: retention prunes every site's log entries",
                           'background job: scheduled log reviews span every site'],
    'apps/logs/views.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/metrics/tasks.py': ['background job: database size is install-wide'],
    'apps/playbooks/expansion.py': ['playbook include: resolved by name on every site, then bounded by including_from'],
    'apps/playbooks/tasks.py': ['background job: baselines run their playbooks on every site, each bounded by its own site'],
    'apps/builder/plan.py': ['playbook names are unique across the install'],
    'apps/playbooks/views.py': ['playbook names are unique across the install',
                                'playbook names are unique across the install',
                                'playbook names are unique across the install'],
    'apps/filetransfer/views.py': ['agent API: the caller is a host, authenticated by its agent token',
                                   'agent API: the caller is a host, authenticated by its agent token'],
    'apps/filetransfer/tasks.py': ['background job: the transfer prune clears expired rows and blobs for every site'],
    'apps/policies/run.py': ['policy run: narrowing is by run permission, checked per host below'],
    'apps/policies/tasks.py': ['background job: a scheduled policy runs, bounded by its own site',
                               "background job: wake a policy's offline hosts just before its window"],
    'apps/policies/validation.py': ['policy names are unique across the install'],
    'apps/remote/rustdesk.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/remote/tasks.py': ['remote session sweep: closes stale sessions on every host'],
    'apps/remote/views.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/remote/ws.py': ["remote session socket: the session's own user, or its host's agent token, is the access control"],
    'apps/reprovision/installer_views.py': ['reprovision installer: the rebuild token is the access control',
                                            'reprovision installer: the rebuild token is the access control',
                                            'reprovision installer: the rebuild token is the access control'],
    'apps/reprovision/tasks.py': ['background job: downloading an OS image, which belongs to no site',
                                  'background job: importing an OS image, which belongs to no site',
                                  'background job: rebuild deadlines are swept on every site',
                                  'background job: stalled image jobs are swept on every site'],
    'apps/stacks/git_views.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/stacks/registries.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/stacks/backup_views.py': ['agent API: the caller is a host, authenticated by its agent token'] * 4,
    'apps/stacks/tasks.py': ["background job: a scheduled volume backup, of one policy's own stack",
                             "background job: auto-update policies span every site's hosts",
                             'background job: gives up on silent volume backups on every site'],
    'apps/stacks/views_edge.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/stacks/views.py': ['agent API: the caller is a host, authenticated by its agent token',
                             'agent API: the caller is a host, authenticated by its agent token'],
    'apps/statuspage/tasks.py': ["background job: retention prunes every site's uptime samples",
                                 "background job: uptime is sampled for every site's hosts"],
    'apps/statuspage/views.py': ['free status page limit is per install',
                                 'public status page: the page token is the access control',
                                 'public status page: the page token is the access control'],
    'apps/tasks/authz.py': ['rollout writes: every host a rollout names must be runnable by the caller',
                            'run trimming: a run is trimmed when any of its tasks is on a site the caller cannot see'],
    'apps/tasks/tasks.py': ['background job: every rollout advances, each re-applying its own site',
                            'background job: stale tasks expire on every site'],
    'apps/tasks/views/agent.py': ['agent API: the caller is a host, authenticated by its agent token'],
    'apps/vulns/scanners/nessus.py': ["background job: scanner results are imported for every site's hosts"],
    'apps/vulns/tasks.py': ["background job: daily vulnerability scores for every site's hosts",
                            "background job: retention prunes every site's score history",
                            "background job: scanner results are imported for every site's hosts",
                            'background job: the KEV list is install-wide',
                            "background job: vulnerability data is matched for every site's hosts"],
}


def _is_test(path):
    return path.name.startswith("test") or path.name == "testsupport.py"


def _in_scoping(rel):
    # vigil/scoping.py was split into the vigil/scoping/ package (S5 07), so
    # every submodule of the package is excluded from the crossing sweep, as
    # the module itself used to be. Its __init__ is a re-export list whose
    # names (`system`, ...) an AST sweep would otherwise read as crossings.
    return rel in ("vigil/scoping.py", "vigil/scoping/__init__.py") \
        or rel.startswith("vigil/scoping/")


def _system_names(tree):
    """Local names bound to vigil.scoping.system by a from-import."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "vigil.scoping":
            names |= {a.asname or a.name for a in node.names
                      if a.name in ("system", "system_view", "system_job")}
    return names


def _is_crossing(call, system_names):
    f = call.func
    if isinstance(f, ast.Attribute) and f.attr == "unscoped":
        return True
    if isinstance(f, ast.Attribute) and f.attr in ("system", "system_view", "system_job"):
        return isinstance(f.value, ast.Name) and f.value.id == "scoping"
    return isinstance(f, ast.Name) and f.id in system_names


def find_crossings(root=SERVER):
    found, bad = {}, []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if ".venv" in path.parts or "migrations" in path.parts or _is_test(path):
            continue
        if _in_scoping(rel):
            continue
        text = path.read_text(encoding="utf-8")
        if "unscoped" not in text and "system" not in text:
            continue
        tree = ast.parse(text, filename=rel)
        system_names = _system_names(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and _is_crossing(node, system_names)):
                continue
            reason = next((k.value for k in node.keywords if k.arg == "reason"), None)
            if not (isinstance(reason, ast.Constant) and isinstance(reason.value, str)):
                bad.append(f"{rel}:{node.lineno} has no literal reason")
                continue
            found.setdefault(rel, []).append(reason.value)
    return {k: sorted(v) for k, v in found.items()}, bad


class ScopeCrossingsTests(SimpleTestCase):
    def test_every_crossing_is_pinned(self):
        found, bad = find_crossings()
        self.assertEqual(bad, [], "a crossing must name its reason as a string literal")
        self.maxDiff = None
        self.assertEqual(found, CROSSINGS,
                         "site-scope crossings changed: review each one, then pin it in CROSSINGS")

    def test_the_scanner_sees_both_forms(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "apps").mkdir()
            (root / "apps" / "views.py").write_text(
                "from vigil import scoping\n"
                "a = Host.objects.unscoped(reason=\"agent ingest\")\n"
                "with scoping.system(reason='nightly purge'):\n    pass\n"
                "@scoping.system_view(reason='agent check-in')\ndef v(r):\n    pass\n"
                "b = Host.objects.unscoped(reason=why)\n"
                "import platform\nplatform.system()\n",
                encoding="utf-8")
            found, bad = find_crossings(root)
        self.assertEqual(found, {"apps/views.py": ["agent check-in", "agent ingest", "nightly purge"]})
        self.assertEqual(len(bad), 1)
        self.assertIn("apps/views.py:8", bad[0])


class AnonymousViewsAreDeclaredTests(SimpleTestCase):
    """Every DRF view open to anonymous callers (AllowAny) either runs in a
    system scope, with its reason on the callback, or is listed here as
    touching no site-owned rows. Once models are scoped, an anonymous request
    sees none of their rows, so an undeclared agent endpoint would quietly
    stop ingest; this test makes that a test failure instead."""

    #: Route -> why it reads no site-owned rows.
    NO_SITE_DATA = {
        "api/v1/health/": "liveness probe; reads nothing",
        "agent/download/<str:platform>/": "serves the agent binary; no host rows",
        # AllowAny only so the view can answer 401 itself (DRF's anonymous
        # answer is 403); _gate denies every unauthenticated or capability-
        # less caller before the first query, and every read after that runs
        # in the caller's own request scope.
        "api/v1/logs/": "_gate denies anonymous; caller-scoped queries only",
        "api/v1/logs/rules/": "_gate denies anonymous; caller-scoped queries only",
        "api/v1/logs/rules/<uuid:rule_id>/": "_gate denies anonymous; caller-scoped queries only",
        "api/v1/logs/retention/": "_gate denies anonymous; caller-scoped queries only",
        "api/v1/logs/export/": "_gate denies anonymous; the search's visibility filter, streamed",
        "api/v1/logs/<uuid:entry_id>/context/": "_gate denies anonymous; the anchor is looked up through the search's visibility",
        "api/v1/logs/analyse/": "_gate denies anonymous; caller-scoped lines only, per-user rows written",
        "api/v1/logs/analyses/": "_gate denies anonymous; the caller sees only their own runs",
        "api/v1/logs/reviews/": "_reviews_gate: administrators of the whole install only",
        "api/v1/logs/reviews/<uuid:review_id>/": "_reviews_gate: administrators of the whole install only",
        "api/v1/logs/reviews/<uuid:review_id>/run/": "_reviews_gate: administrators of the whole install only",
    }

    def test_every_allow_any_view_is_declared(self):
        from rest_framework.permissions import AllowAny

        from vigil.test_site_isolation import all_routes

        undeclared, stale = [], set(self.NO_SITE_DATA)
        for route, callback in all_routes():
            cls = getattr(callback, "cls", None)
            if cls is None or AllowAny not in getattr(cls, "permission_classes", ()):
                continue
            stale.discard(route)
            if getattr(callback, "_vigil_scope_reason", None):
                continue
            if route in self.NO_SITE_DATA:
                continue
            undeclared.append(route)
        self.assertEqual(sorted(undeclared), [],
                         "AllowAny views with no @scoping.system_view and no NO_SITE_DATA entry")
        self.assertEqual(sorted(stale), [], "stale NO_SITE_DATA entries")
