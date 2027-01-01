import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

watch = runpy.run_path(str(Path(__file__).resolve().parents[1]/"deploy/sensors/watchdog.py"))


class WatchdogTest(unittest.TestCase):
    @patch("subprocess.run")
    def test_publishes_only_status(self, run):
        run.side_effect = [subprocess.CompletedProcess([], 0, "pin falco running none"),
                           subprocess.TimeoutExpired("docker", 8)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"status.json"
            pins = {name: {"amd64": "pin"} for name in ("falco", "suricata")}
            watch["publish"](path, pins, "amd64")
            data = json.loads(path.read_text())
            self.assertGreater(data.pop("checked"), 0)
            self.assertEqual(data, {"falco": "running", "suricata": "unavailable"})
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    @patch("subprocess.run")
    def test_states(self, run):
        for raw, state in [
            ("pin falco running healthy", "running"), ("pin falco running unhealthy", "unhealthy"),
            ("pin falco exited none", "exited"), ("pin falco paused healthy", "paused"),
            ("other falco running none", "unexpected"), ("pin other running none", "unexpected"),
            ("garbage", "unavailable"),
        ]:
            run.return_value = subprocess.CompletedProcess([], 0, raw)
            self.assertEqual(watch["probe"]("falco", "pin"), state)


if __name__ == "__main__":
    unittest.main()
