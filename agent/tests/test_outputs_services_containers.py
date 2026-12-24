"""Service and container actions report the fact a later step branches on."""

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import executor
from vigil_agent.actions import services
from vigil_agent.config import AgentConfig


def _config(**kw):
    base = dict(server_url="https://vigil.example.com", agent_token="t", mode="full_control")
    base.update(kw)
    return AgentConfig(**base)


def _fake_run(answers):
    def run(cmd, timeout=None, extra_env=None):
        for key, value in answers.items():
            if key in " ".join(cmd):
                return value
        return "ok"
    return run


def _systemctl(answer):
    return patch.object(executor.subprocess, "run",
                        return_value=SimpleNamespace(stdout=answer + "\n", returncode=0))


class ServiceOutputTests(unittest.TestCase):
    def test_service_actions_report_active(self):
        for handler in (executor._restart_service, executor._start_service,
                        executor._stop_service, executor._reload_service):
            with patch.object(executor, "_run", _fake_run({})):
                with _systemctl("active"):
                    self.assertEqual(handler({"service_name": "nginx"}, _config()).data, {"active": True})
                with _systemctl("inactive"):
                    self.assertEqual(handler({"service_name": "nginx"}, _config()).data, {"active": False})

    def test_enable_disable_report_enabled(self):
        with patch.object(executor, "_run", _fake_run({})), _systemctl("enabled"):
            self.assertEqual(executor._enable_service({"service_name": "nginx"}, _config()).data, {"enabled": True})
        with patch.object(executor, "_run", _fake_run({})), _systemctl("disabled"):
            self.assertEqual(executor._disable_service({"service_name": "nginx"}, _config()).data, {"enabled": False})


class ContainerOutputTests(unittest.TestCase):
    """Driven through a fake engine on a real Unix socket (M11)."""

    def setUp(self):
        from tests.fake_engine import FakeEngine
        from vigil_agent import engine

        patcher = patch.object(executor.collector, "request_docker_recheck")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.running = True
        self.fake = FakeEngine(routes={
            ("POST", "/containers/web/restart"): (204, b""),
            ("POST", "/containers/web/start"): (304, b""),
            ("POST", "/containers/web/stop"): (204, b""),
            ("DELETE", "/containers/web"): (204, b""),
            ("GET", "/containers/web/json"): lambda path, body: (
                200, {"State": {"Running": self.running}, "LogPath": self.log_path}),
            ("POST", "/images/create"): (200, b'{"status":"Pulling from library/nginx"}\n'
                                              b'{"status":"Status: Image is up to date"}\n'),
            ("GET", "/images/nginx:alpine/json"): (200, {"Id": "sha256:abc"}),
        })
        self.addCleanup(self.fake.close)
        self.log_path = "/nonexistent/x.log"
        client = engine.EngineClient(self.fake.path)
        engine_patch = patch.object(executor, "_engine", return_value=client)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def test_container_actions_report_running(self):
        for handler, running in ((executor._restart_container, True),
                                 (executor._start_container, True),
                                 (executor._stop_container, False)):
            self.running = running
            self.assertEqual(handler({"container_name": "web"}, _config()).data,
                             {"running": running})

    def test_pull_reports_image_id(self):
        out = executor._pull_image({"image": "nginx:alpine"}, _config())
        self.assertEqual(out.data, {"image_id": "sha256:abc"})
        self.assertIn("up to date", out)
        self.assertIn(("POST", "/v1.47/images/create?fromImage=nginx&tag=alpine", None),
                      self.fake.requests)

    def test_a_pull_error_in_the_stream_fails(self):
        self.fake.routes[("POST", "/images/create")] = (
            200, b'{"error":"pull access denied for nope"}\n')
        with self.assertRaises(RuntimeError) as ctx:
            executor._pull_image({"image": "nope:1"}, _config())
        self.assertIn("pull access denied", str(ctx.exception))

    def test_remove_reports_removed(self):
        self.assertEqual(executor._remove_container({"container_name": "web"}, _config()).data,
                         {"removed": True})
        self.assertIn(("DELETE", "/v1.47/containers/web?force=true", None),
                      self.fake.requests)

    def test_remove_takes_unnamed_volumes_only_when_asked(self):
        for volumes, query in (("true", "force=true&v=true"), ("false", "force=true")):
            executor._remove_container(
                {"container_name": "web", "volumes": volumes, "forget": "true"}, _config())
            self.assertEqual(self.fake.requests[-1], ("DELETE", f"/v1.47/containers/web?{query}", None))

    def test_compose_reports_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".yml") as f:
            with patch.object(executor, "_run", _fake_run({})) as run, \
                 patch.object(executor, "_compose_cmd", return_value=["docker", "compose"]), \
                 patch.object(executor, "_validate_path", return_value=Path(f.name)):
                self.assertEqual(executor._docker_compose_up({"compose_file": f.name}, _config()).data,
                                 {"compose_file": f.name})
                self.assertEqual(executor._docker_compose_down({"compose_file": f.name}, _config()).data,
                                 {"compose_file": f.name})

    def test_compose_up_builds_only_when_asked(self):
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".yml") as f:
            for params, tail in (({}, ["up", "-d"]), ({"build": True}, ["up", "-d", "--build"]),
                                 ({"build": "true", "services": "web"}, ["up", "-d", "--build", "web"])):
                with self.subTest(params=params), \
                        patch.object(executor, "_run", return_value="") as run, \
                        patch.object(executor, "_compose_cmd", return_value=["docker", "compose"]), \
                        patch.object(executor, "_validate_path", return_value=Path(f.name)):
                    executor._docker_compose_up({"compose_file": f.name, **params}, _config())
                    self.assertEqual(run.call_args[0][0][-len(tail):], tail)
            with self.assertRaises(ValueError), \
                    patch.object(executor, "_validate_path", return_value=Path(f.name)):
                executor._docker_compose_up({"compose_file": f.name, "build": "maybe"}, _config())

    def test_compose_env_points_at_the_engine_socket(self):
        self.assertEqual(executor._compose_env(), {"DOCKER_HOST": f"unix://{self.fake.path}"})

    def test_clear_logs_reports_truncated(self):
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"log")
        self.log_path = f.name
        self.assertEqual(executor._clear_docker_logs({"container_name": "web"}, _config()).data,
                         {"truncated": True})
        self.log_path = "/nonexistent/x.log"
        self.assertEqual(executor._clear_docker_logs({"container_name": "web"}, _config()).data,
                         {"truncated": False})
        self.assertEqual(executor._clear_docker_logs({}, _config()).data, {"truncated": False})



class CheckServiceTests(unittest.TestCase):
    """The words every example uses are systemd's own, and used to be ignored."""

    def check(self, expect, state):
        with patch.object(services.subprocess, "run", return_value=SimpleNamespace(stdout=f"{state}\n", returncode=0)):
            return services._check_service({"service_name": "nginx", "expect": expect}, None)

    def test_it_fails_when_the_service_is_not_as_expected(self):
        for expect, state in (("active", "inactive"), ("running", "failed"), ("inactive", "active")):
            with self.subTest(expect=expect, state=state), self.assertRaisesRegex(RuntimeError, "expected"):
                self.check(expect, state)
        for expect, state in (("active", "active"), ("stopped", "inactive"), ("", "inactive")):
            with self.subTest(expect=expect, state=state):
                self.assertEqual(self.check(expect, state).data["state"], state)

    def test_a_state_it_does_not_know_is_refused(self):
        with self.assertRaisesRegex(ValueError, "active or inactive"):
            self.check("enabled", "active")


if __name__ == "__main__":
    unittest.main()
