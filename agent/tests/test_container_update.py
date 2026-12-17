"""container_update: update a container inside a maintenance window and roll
it back on its own digest when the new build is unhealthy.

Same seams as test_update_container: ``_run`` (compose), ``_docker_inspect``
and the Engine API seams are mocked — no engine ever runs here. The health
wait is polled, not slept through: ``time.sleep`` is patched so a two-poll
wait costs nothing.
"""
import contextlib

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.config import AgentConfig

COMPOSE_LABELS = {
    "com.docker.compose.project": "stack",
    "com.docker.compose.service": "web",
    "com.docker.compose.project.config_files": "/srv/stack/docker-compose.yml",
}
OLD_ID = "sha256:" + "a" * 32
NEW_ID = "sha256:" + "b" * 32
OLD_DIGEST = "nginx@sha256:" + "c" * 64


def _config(tmp: str) -> AgentConfig:
    return AgentConfig(
        server_url="https://vigil.example.com",
        agent_token="t",
        mode="full_control",
        data_dir=Path(tmp),
    )


def _spec(image_id, image_ref, labels=None):
    return {
        "Image": image_id,
        "Config": {
            "Image": image_ref,
            "Labels": labels or {},
        },
    }


def _state(running=True, restarts=0, health=None):
    state = {"Running": running, "RestartCount": restarts}
    if health:
        state["Health"] = {"Status": health}
    return {"State": state}


def _image(refs=(), healthcheck=None):
    cfg = {}
    if healthcheck is not None:
        cfg["Healthcheck"] = healthcheck
    return {"Id": NEW_ID, "RepoDigests": list(refs), "Config": cfg}


@contextlib.contextmanager
def seams(calls, spec, *, images=None, container_states=None,
          pulled=NEW_ID, after=NEW_ID, rollback=None):
    """Patch every way _container_update reaches the engine, compose or a
    nested rollback. ``container_states`` is the queue of /containers/json
    answers the health wait consumes (its last entry repeats)."""
    def fake_run(cmd, timeout=60, extra_env=None):
        calls.append(cmd)
        return "ok"

    states = list(container_states or [_state(health="healthy")])
    seen = {"container": 0}

    def fake_inspect(ref, *, kind="container"):
        if kind == "image":
            table = images or {}
            return table.get(ref) or _image()
        i = seen["container"]
        seen["container"] += 1
        return spec if i == 0 else states[min(i - 1, len(states) - 1)]

    rb = patch.object(executor, "_container_rollback",
                      return_value="rolled back") if rollback else None
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(executor, "_run", side_effect=fake_run))
        stack.enter_context(patch.object(executor, "_docker_inspect", side_effect=fake_inspect))
        stack.enter_context(patch.object(
            executor, "_pull",
            side_effect=lambda image, auth=None: calls.append(["docker", "pull", image]) or ""))
        stack.enter_context(patch.object(executor, "_image_id", return_value=pulled))
        stack.enter_context(patch.object(executor, "_container_image_id", return_value=after))
        stack.enter_context(patch.object(executor, "_compose_cmd", return_value=["docker", "compose"]))
        stack.enter_context(patch.object(executor, "_compose_env", return_value={}))
        stack.enter_context(patch.object(executor, "_recreate_container", return_value="recreated"))
        stack.enter_context(patch.object(executor.collector, "request_docker_recheck"))
        stack.enter_context(patch.object(
            executor, "_engine", return_value=MagicMock(get=MagicMock(return_value=[]))))
        stack.enter_context(patch("time.sleep"))
        mock = stack.enter_context(rb) if rb else None
        yield mock


def _update(params=None, *, spec=None, **kw):
    calls = []
    spec = spec or _spec(OLD_ID, "nginx:latest")
    with tempfile.TemporaryDirectory() as tmp, seams(calls, spec, **kw) as rollback:
        out = executor._container_update(params or {"container_name": "web"}, _config(tmp))
    return out, calls, rollback


class ContainerUpdateTests(unittest.TestCase):
    def test_standalone_success_pulls_recreates_and_waits(self):
        out, calls, rollback = _update(
            images={OLD_ID: _image(refs=[OLD_DIGEST]),
                    "nginx:latest": _image(refs=[OLD_DIGEST],
                                           healthcheck={"Test": ["CMD", "curl", "-f", "x"]})},
            container_states=[_state(health="starting"), _state(health="healthy")],
            rollback=True)
        data = out.data
        self.assertTrue(data["updated"])
        self.assertTrue(data["healthy"])
        self.assertFalse(data["rolled_back"])
        self.assertEqual(data["old_image_digest"], OLD_DIGEST)
        self.assertEqual(data["via"], "recreate")
        self.assertEqual(calls[0], ["docker", "pull", "nginx:latest"])
        rollback.assert_not_called()
        self.assertIn("healthy", out)

    def test_unhealthy_leads_to_rollback_on_the_exact_old_digest(self):
        out, _calls, rollback = _update(
            params={"container_name": "web", "health_wait_seconds": 10},
            images={OLD_ID: _image(refs=[OLD_DIGEST]),
                    "nginx:latest": _image(refs=[OLD_DIGEST],
                                           healthcheck={"Test": ["CMD", "true"]})},
            container_states=[_state(health="starting")],
            after=NEW_ID, rollback=True)
        rollback.assert_called_once_with(
            {"container_name": "web", "image": OLD_DIGEST}, _config_any())
        data = out.data
        self.assertTrue(data["rolled_back"])
        self.assertFalse(data["healthy"])
        self.assertEqual(data["rollback_image"], OLD_DIGEST)
        self.assertIn("rolled back", out)

    def test_rollback_uses_the_old_image_id_when_there_is_no_digest(self):
        out, _calls, rollback = _update(
            params={"container_name": "web", "health_wait_seconds": 10},
            images={"nginx:latest": _image(refs=[], healthcheck={"Test": ["CMD", "true"]})},
            container_states=[_state(health="unhealthy")],
            rollback=True)
        rollback.assert_called_once_with(
            {"container_name": "web", "image": OLD_ID}, _config_any())
        self.assertTrue(out.data["rolled_back"])

    def test_no_healthcheck_path_watches_the_restart_count(self):
        # exits-and-restarts within the wait: rollback
        out, _calls, rollback = _update(
            params={"container_name": "web", "health_wait_seconds": 10},
            images={"nginx:latest": _image(refs=[OLD_DIGEST], healthcheck=None)},
            container_states=[_state(running=True, restarts=0), _state(running=True, restarts=1)],
            rollback=True)
        rollback.assert_called_once()
        self.assertTrue(out.data["rolled_back"])

    def test_no_healthcheck_running_and_still_healthy(self):
        out, _calls, rollback = _update(
            params={"container_name": "web", "health_wait_seconds": 10},
            images={"nginx:latest": _image(refs=[OLD_DIGEST], healthcheck=None)},
            container_states=[_state(running=True, restarts=0)],
            rollback=True)
        rollback.assert_not_called()
        self.assertTrue(out.data["healthy"])
        self.assertFalse(out.data["rolled_back"])

    def test_exiting_within_the_wait_rolls_back(self):
        out, _calls, rollback = _update(
            params={"container_name": "web", "health_wait_seconds": 10},
            images={"nginx:latest": _image(refs=[OLD_DIGEST], healthcheck=None)},
            container_states=[_state(running=False, restarts=0)],
            rollback=True)
        rollback.assert_called_once()
        self.assertTrue(out.data["rolled_back"])

    def test_compose_container_updates_through_compose_then_waits(self):
        spec = _spec(OLD_ID, "nginx:latest", COMPOSE_LABELS)
        out, calls, _rollback = _update(
            spec=spec,
            images={"nginx:latest": _image(refs=[OLD_DIGEST],
                                           healthcheck={"Test": ["CMD", "true"]})},
            container_states=[_state(health="healthy")])
        pull = [c for c in calls if "compose" in c and "pull" in c]
        self.assertEqual(pull, [[
            "docker", "compose", "-p", "stack", "-f", "/srv/stack/docker-compose.yml",
            "pull", "web"]])
        up = [c for c in calls if "compose" in c and "up" in c]
        self.assertEqual(up, [[
            "docker", "compose", "-p", "stack", "-f", "/srv/stack/docker-compose.yml",
            "up", "-d", "--no-deps", "web"]])
        self.assertEqual(out.data["via"], "compose")
        self.assertTrue(out.data["updated"])

    def test_a_current_container_is_not_recreated(self):
        out, _calls, rollback = _update(
            spec=_spec(OLD_ID, "alpine:latest"),
            images={"alpine:latest": _image(refs=[])},
            pulled=OLD_ID, after=OLD_ID, rollback=True)
        rollback.assert_not_called()
        self.assertFalse(out.data["updated"])
        self.assertIn("already current", out)

    def test_a_digest_pinned_container_is_left_alone(self):
        out, calls, _rollback = _update(spec=_spec(OLD_ID, "nginx@sha256:" + "d" * 64))
        self.assertIn("pinned", out)
        self.assertFalse(out.data["updated"])
        self.assertFalse(any(a in ("pull", "up", "run") for c in calls for a in c))

    def test_a_pull_failure_is_reported_not_rolled(self):
        # nothing was recreated yet, so there is nothing to roll back: raise
        with tempfile.TemporaryDirectory() as tmp:
            spec = _spec(OLD_ID, "nginx:latest")
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(executor, "_docker_inspect", return_value=spec))
                stack.enter_context(patch.object(
                    executor, "_pull",
                    side_effect=RuntimeError("pull nginx:latest: no such tag")))
                stack.enter_context(patch.object(executor, "_recreate_container"))
                with self.assertRaises(RuntimeError):
                    executor._container_update({"container_name": "web"}, _config(tmp))

    def test_bad_names_refused(self):
        for name in ("-evil", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                _update(params={"container_name": name})

    def test_registered(self):
        from vigil_agent.config import _ALL_ACTIONS
        from vigil_agent.features import FEATURES

        self.assertIn("container_update", _ALL_ACTIONS)
        self.assertIn("container_update", executor._HANDLERS)
        self.assertIn("container_update", FEATURES)


class _AnyConfig:
    """Matches any AgentConfig: tests build throwaway ones for call checks."""

    def __eq__(self, other):
        return isinstance(other, AgentConfig)

    def __hash__(self):
        return 0


def _config_any():
    return _AnyConfig()


if __name__ == "__main__":
    unittest.main()
