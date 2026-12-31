"""Test deployment paths without accessing systemd, Docker or system directories."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


class InstallTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.src = root / "release"
        self.src.mkdir()
        for name in ["configs", "deploy", "scripts"]:
            shutil.copytree(ROOT / name, self.src / name)
        (self.src / "alya").write_bytes(b"binary")
        self.calls = []
        self.install = runpy.run_path(str(ROOT / "scripts/install"))["install"]
        self.env = self.install.__globals__
        self.env.update(ROOT=self.src, SENSORS=root/"sensors", BIN=root/"bin/alya",
                        UNIT=root/"systemd/alya-soc.service", CONFIG=root/"etc/config.json",
                        JOURNAL=root/"systemd/override.conf", run=lambda *args: self.calls.append(args))
        self.args = SimpleNamespace(core_only=False, offline=False, interface=None)

    def test_default_and_repeat(self):
        self.install(self.args)
        self.assertEqual(self.calls[0], (self.env["SENSORS"]/"scripts/sensors", "up"))
        self.assertIn(("systemctl", "enable", "docker.service"), self.calls)
        self.assertIn(("systemctl", "enable", "alya-soc.service"), self.calls)
        self.assertTrue(self.env["JOURNAL"].exists())
        for key in ("CONFIG", "UNIT", "JOURNAL"):
            self.env[key].write_text("custom")
        self.install(self.args)
        for key in ("CONFIG", "UNIT", "JOURNAL"):
            self.assertEqual(self.env[key].read_text(), "custom")

    def test_upgrade(self):
        root = self.src.parent
        old = root / "etc/systemd/system/aegis-soc.service"
        config = root / "etc/aegis-soc/config.json"
        for path in (old, config):
            path.parent.mkdir(parents=True)
            path.write_text("custom")
        self.env["select_layout"](root)
        self.args.core_only = True
        self.install(self.args)
        self.assertEqual((root / "usr/local/bin/aegis-soc").read_bytes(), b"binary")
        self.assertIn(("systemctl", "restart", "aegis-soc.service"), self.calls)
        self.assertEqual(old.read_text(), "custom")
        self.assertEqual(config.read_text(), "custom")
        (root / "etc/alya-soc").mkdir()
        with self.assertRaises(SystemExit):
            self.env["select_layout"](root)

    def test_core_only(self):
        self.args.core_only = True
        self.install(self.args)
        self.assertFalse(self.env["SENSORS"].exists())
        self.assertFalse(self.env["JOURNAL"].exists())
        self.assertTrue(all(cmd[0] == "systemctl" for cmd in self.calls))

    def test_failure(self):
        def fail(*args):
            raise subprocess.CalledProcessError(1, args)
        self.env["run"] = fail
        with self.assertRaises(subprocess.CalledProcessError):
            self.install(self.args)
        self.assertFalse(self.env["BIN"].exists())

    def test_offline(self):
        self.args.offline = True
        self.args.interface = "eno1"
        pins = json.loads((self.src/"deploy/sensors/images.json").read_text())
        rules = Path("rules-" + pins["suricata"]["version"])
        cache = self.src/"sensor-cache"
        (cache/rules).mkdir(parents=True)
        for f in ["SHA256SUMS", "images.tar", rules/"suricata.rules", rules/"classification.config", "unrelated"]:
            (cache/f).write_bytes(b"fixture")
        self.install(self.args)
        self.assertEqual(self.calls[0][1:], ("up", "--offline", "--interface", "eno1"))
        imported = self.env["SENSORS"]/"sensor-cache"
        self.assertFalse((imported/"unrelated").exists())
        shutil.rmtree(cache)
        self.install(self.args)
        self.assertEqual((imported/"images.tar").read_bytes(), b"fixture")


if __name__ == "__main__":
    unittest.main()
