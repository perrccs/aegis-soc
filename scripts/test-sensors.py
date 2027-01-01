"""Run only in CI or on an isolated Docker test host after sensors bundle."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

s = runpy.run_path(str(Path(__file__).with_name("sensors")))
docker = s["docker"]
s["verify_bundle"]()
docker("load", "-i", s["ARCHIVE"])
for name in s["PINS"]:
    if not s["present"](name):
        raise SystemExit("Missing pinned engine " + name)
# Replay one generated ICMP packet between documentation addresses with
# networking disabled. No BPF access, host mounts or live interface.
with tempfile.TemporaryDirectory() as tmp:
    packet = bytes.fromhex("02000000000202000000000108004500001c000100004001f6dc"
                           "c0000201c00002020800f7fd00010001")
    capture = Path(tmp) / "test.pcap"
    capture.write_bytes(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                        + struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet)
    rule = Path(tmp) / "test.rules"
    rule.write_text('alert icmp any any -> any any (msg:"ALYA synthetic delivery test"; sid:10000001; rev:1;)\n')
    for f in (capture, rule):
        f.chmod(0o644)
    output = docker("run", "--rm", *s["BASE"], "--network=none", "--read-only",
                    "--tmpfs", "/tmp", *s["config_mount"](), *s["bind"](capture, "/test.pcap"),
                    *s["bind"](rule, "/test.rules"),
                    *s["bind"](s["CACHE"] / "alerts.yaml", "/alerts.yaml"),
                    "--entrypoint", "/usr/bin/suricata", s["image"]("suricata"),
                    "-c", "/etc/suricata/suricata.yaml", "--include", "/alerts.yaml",
                    "-l", "/tmp", "-r", "/test.pcap", "-k", "none", "-S", "/test.rules",
                    capture=True)
    alerts = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    if len(alerts) != 1 or alerts[0]["alert"]["signature_id"] != 10000001:
        raise SystemExit("Missing test alert")
    print("Offline Suricata alert verified")

# Use a private name and the pinned image without capture privileges.
watch = runpy.run_path(str(Path(__file__).resolve().parents[1]/"deploy/sensors/watchdog.py"))
with tempfile.TemporaryDirectory() as tmp:
    name = "test-" + Path(tmp).name
    image = s["image"]("suricata")
    cid = docker("run", "-d", *s["BASE"], "--network=none", "--read-only",
                 "--name", "alya-" + name, "--label", s["LABEL"] + "=" + name,
                 "--entrypoint", "/bin/sh", image, "-c", "exec sleep 60", capture=True)
    try:
        if watch["probe"](name, image) != "running":
            raise SystemExit("Watchdog missed running container")
        docker("kill", cid)
        docker("wait", cid)
        if watch["probe"](name, image) != "exited":
            raise SystemExit("Watchdog missed stopped container")
    finally:
        docker("rm", "-f", cid)
