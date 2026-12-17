"""collect_docker_updates turns running containers into image_outdated points."""
import unittest
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own
from vigil_agent.collector import docker_updates

LOCAL = "sha256:" + "a" * 64
NEWER = "sha256:" + "b" * 64


class OutdatedImageTests(unittest.TestCase):
    def _collect(self, remote):
        def api(path):
            if path == "/containers/json":
                return [{"Image": "nginx:1.27", "Names": ["/web"], "ImageID": "img1"}]
            return {"RepoDigests": [f"nginx@{LOCAL}"]}

        with patch.object(docker_updates, "_engine_available", return_value=True), \
             patch.object(docker_updates, "_docker_api_get", side_effect=api), \
             patch.object(docker_updates, "_get_registry_digest", return_value=remote):
            return {m["metric"]: m for m in docker_updates.collect_docker_updates()}

    def test_a_newer_registry_digest_is_outdated(self):
        point = self._collect(NEWER)["image_outdated"]
        self.assertEqual(point["value"], 1.0)
        self.assertEqual(point["labels"]["container_name"], "web")
        self.assertTrue(point["time"])

    def test_the_same_digest_is_up_to_date(self):
        self.assertEqual(self._collect(LOCAL)["image_outdated"]["value"], 0.0)


if __name__ == "__main__":
    unittest.main()
