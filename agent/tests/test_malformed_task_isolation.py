"""One task the agent cannot read must not end the whole check-in batch.

A check-in response hands over tasks the server has already marked DISPATCHED.
`_process_tasks` used to read ``task["id"]``/``task["action"]``/``task["nonce"]``
outside any per-task error handling, so an entry missing one of them — or not an
object at all — raised out of the loop: that task was counted as a failed
check-in, the agent backed off, and every valid task behind it in the same
response was never looked at. Nothing sends them again; they only expire.

Reproduced on main (de8ea97): `KeyError 'nonce'` on the first entry meant the
valid task after it never ran."""
import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

import base64
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from nacl.signing import SigningKey
from vigil_agent import __main__ as agent_main
from vigil_agent import nonce_store as ns
from vigil_agent import verify
from vigil_agent.verify import verify_task_signature

KEY = SigningKey.generate()
TOKEN = "this-agents-token"


def _now(delta=0):
    return (datetime.now(UTC) + timedelta(seconds=delta)).isoformat()


class _Gone:
    """Marks a field the response left out entirely."""


def task(task_id=None, **over):
    """A v2-signed task this agent will run. `over` replaces envelope fields and
    `_Gone` drops one — which is how a broken response looks; the signature then
    covers whatever the entry ended up carrying, so a hole in it shows up as
    exactly that rather than as some other field's default."""
    nonce = "n-" + (task_id or "") if task_id else "n1"
    envelope = {"id": "t-" + (task_id or "plain"), "host_id": "h1",
                "action": "check_service", "params": {"service_name": "cron"},
                "nonce": nonce, "ttl_seconds": 300, "dispatched_at": _now(), **over}
    envelope = {k: v for k, v in envelope.items() if v is not _Gone}
    fields = {k: envelope[k] for k in ("id", "host_id", "action", "params",
                                       "nonce", "ttl_seconds") if k in envelope}
    fields.update({"dispatched_at": envelope["dispatched_at"],
                   "agent": verify.agent_fingerprint(TOKEN), "v": 2})
    signature = KEY.sign(json.dumps(fields, sort_keys=True).encode()).signature
    return dict(envelope, signature=base64.b64encode(signature).decode(), sig_v=2)


class _Cfg:
    mode = "full_control"
    agent_token = TOKEN


class BatchIsolationTests(unittest.TestCase):
    """The issue's repro: a malformed entry with a valid task behind it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ns.NonceStore(Path(self.tmp.name))
        self.rejected, self.ran = [], []
        for name, fn in (("_report_rejected", lambda c, t, r: self.rejected.append((t["id"], r))),
                         ("execute_action", lambda action, params, config: self.ran.append(action) or "ok"),
                         ("_report_completed", lambda *a, **k: None),
                         ("_report_failed", lambda *a, **k: None),
                         ("_privilege_mismatch", lambda c: False)):
            p = patch.object(agent_main, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def _process(self, tasks):
        agent_main._process_tasks(tasks, _Cfg(), self.store, KEY.verify_key)

    def _ids(self):
        """The tasks the batch reported against, in the order they arrived."""
        return [task_id for task_id, _ in self.rejected]

    def test_the_issues_repro_a_task_with_no_nonce_runs_the_one_behind_it(self):
        self._process([task("broken", nonce=_Gone), task("good")])
        self.assertEqual(self.ran, ["check_service"],
                         "the valid task after a malformed one must still run")
        self.assertEqual(self._ids(), ["t-broken"])

    def test_a_task_with_a_null_nonce_runs_the_one_behind_it(self):
        self._process([task("nuller", nonce=None), task("good")])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self._ids(), ["t-nuller"])

    def test_an_entry_that_is_not_an_object_does_not_stop_the_batch(self):
        self._process(["not a task", None, 7, task("good")])
        self.assertEqual(self.ran, ["check_service"])

    def test_a_task_with_no_id_cannot_be_reported_but_still_does_not_run(self):
        """The result endpoint keys by task id, so there is nothing to settle
        this row; the expiry sweep is what closes it."""
        self._process([task(id=_Gone), task("good")])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self.rejected, [])

    def test_a_task_whose_nonce_is_the_wrong_type_is_refused_rather_than_run(self):
        """The replay check cannot guard a nonce it cannot read, so the entry is
        refused here — and the one behind it still runs."""
        self._process([task("numbered", nonce=7), task("good")])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self._ids(), ["t-numbered"])

    def test_a_malformed_entry_records_no_nonce(self):
        """A task never run must not leave a nonce behind: the same dispatch
        sent again properly may not come back as a replay."""
        self._process([task("reused", nonce=_Gone), task("good")])
        self.assertEqual(self.store.seen("n-reused"), False)

    def test_null_params_is_an_action_with_no_inputs_not_a_malformed_task(self):
        """The server's Task.params is a nullable JSONField: an action with no
        inputs reaches the agent with params null."""
        self._process([task("nullparams", params=None)])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self.rejected, [])

    def test_a_task_with_no_action_is_refused_and_the_batch_goes_on(self):
        """The action name is part of what the signature covers, so an entry
        without one cannot be checked; the task behind it still runs."""
        self._process([task("noaction", action=_Gone), task("good")])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self._ids(), ["t-noaction"])

    def test_every_malformed_entry_in_a_batch_is_reported(self):
        self._process([{"id": "t-nothing-else"}, task("nullnonce", nonce=None),
                       task("good")])
        self.assertEqual(self.ran, ["check_service"])
        self.assertEqual(self._ids(), ["t-nothing-else", "t-nullnonce"])


class SignatureGateTests(unittest.TestCase):
    """`verify_task_signature` is handed untrusted entries too: it reports one
    it cannot read as False rather than raising out of the loop."""

    def _verify(self, entry):
        return verify_task_signature(entry, KEY.verify_key, agent_token=TOKEN)

    def test_a_task_missing_its_nonce_verifies_as_false_rather_than_raising(self):
        self.assertFalse(self._verify(task("nb", nonce=_Gone)))

    def test_a_task_missing_its_id_verifies_as_false_rather_than_raising(self):
        self.assertFalse(self._verify(task(id=_Gone)))

    def test_a_task_missing_its_action_verifies_as_false_rather_than_raising(self):
        self.assertFalse(self._verify(task("na", action=_Gone)))

    def test_absent_params_still_verifies_because_the_server_signs_its_default(self):
        fields = {"id": "t-plain", "host_id": "h1", "action": "check_service",
                  "params": {}, "nonce": "plain", "ttl_seconds": 300,
                  "dispatched_at": _now(),
                  "agent": verify.agent_fingerprint(TOKEN), "v": 2}
        signature = KEY.sign(json.dumps(fields, sort_keys=True).encode()).signature
        entry = {k: v for k, v in fields.items() if k != "params"}
        entry["signature"] = base64.b64encode(signature).decode()
        entry["sig_v"] = 2
        self.assertTrue(self._verify(entry))


if __name__ == "__main__":
    unittest.main()
