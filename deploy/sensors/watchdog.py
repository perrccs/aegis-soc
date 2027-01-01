"""Publish only fixed state names for the two installer-managed sensors."""
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time

STATUS = Path("/run/alya-watchdog/status.json")
FORMAT = ('{{.Image}} {{index .Config.Labels "org.alya-soc.sensor"}} '
          '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}')


def probe(name, image):
    try:
        result = subprocess.run(
            ["docker", "--host=unix:///run/docker.sock", "inspect", "--type=container",
             "--format", FORMAT, "alya-" + name],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent"},
            check=True, capture_output=True, text=True, timeout=8)
        actual, label, state, health = result.stdout.split()
    except (OSError, ValueError, subprocess.SubprocessError):
        return "unavailable"
    if actual != image or label != name:
        return "unexpected"
    if state != "running":
        return state if state in ("paused", "restarting", "exited", "dead", "created") else "unavailable"
    if health in ("starting", "unhealthy"):
        return health
    return "running" if health in ("none", "healthy") else "unavailable"


def publish(path, pins, arch):
    states = {name: probe(name, pins[name][arch]) for name in ("falco", "suricata")}
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        staged = Path(folder) / "status"
        staged.write_text(json.dumps(dict(states, checked=int(time.time()))))
        staged.chmod(0o644)
        os.replace(staged, path)
    if any(state != "running" for state in states.values()):
        print("Sensor warning", states)


if __name__ == "__main__":
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    publish(STATUS, json.loads(Path(__file__).with_name("images.json").read_text()), arch)
