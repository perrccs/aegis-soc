#!/usr/bin/python
"""Read local systemd, CrowdSec LAPI registration and nftables evidence."""
from datetime import datetime, timezone
import base64
import http.client
import json
import os
import re
import stat
from pathlib import Path
import subprocess

from ansible.module_utils.basic import AnsibleModule


def command(*args):
    try:
        result = subprocess.run(args, capture_output=True, timeout=8, check=True,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        return None


def polling(rows, name, now):
    if not name or not isinstance(rows, list):
        return False
    for row in rows:
        if not isinstance(row, dict) or row.get("name") != name or row.get("revoked") is not False:
            continue
        try:
            last = datetime.fromisoformat(row["last_pull"].replace("Z", "+00:00"))
            return 0 <= (now - last).total_seconds() <= 120
        except (AttributeError, KeyError, TypeError, ValueError):
            return False
    return False


def input_drop(data, family, table, blacklist):
    """Require a source address lookup and drop in the same input rule."""
    objects = data["nftables"]
    chains = {c["name"] for obj in objects for c in [obj.get("chain", {})]
              if c.get("table") == table and c.get("family") == family and c.get("hook") == "input"}
    for obj in objects:
        rule = obj.get("rule", {})
        if (rule.get("chain") not in chains or rule.get("table") != table
                or rule.get("family") != family):
            continue
        matched = False
        for expr in rule.get("expr", []):
            m = expr.get("match", {})
            target = m.get("right")
            if (m.get("op") in ("in", "==") and isinstance(target, str)
                    and (target == "@" + blacklist or target.startswith("@" + blacklist + "-"))
                    and m.get("left") == {"payload": {"protocol": family, "field": "saddr"}}):
                matched = True
            if matched and "drop" in expr:
                return True
    return False


def ready(port, viewer):
    # A dedicated local viewer credential stays on its machine.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        fd = os.open(viewer, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 128:
                return False
            secret = f.read(128).strip()
        if not re.fullmatch(b"[a-f0-9]{64}", secret):
            return False
        auth = base64.b64encode(b"viewer:" + secret).decode("ascii")
        conn.request("GET", "/-/ready", headers={"Authorization": "Basic " + auth})
        response = conn.getresponse()
        return response.status == 200 and json.loads(response.read(4096)).get("ready") is True
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def report(name, port, viewer):
    legacy = Path("/etc/systemd/system/aegis-soc.service").is_file()
    service = "aegis-soc" if legacy else "alya-soc"
    if legacy and Path("/etc/systemd/system/alya-soc.service").is_file():
        return {"aegis": False, "ready": False, "legacy": legacy}
    state = {"legacy": legacy}
    if viewer is None:
        viewer = f"/var/lib/{service}/data/events.json.access/viewer"
    for key, unit in [("aegis", service), ("crowdsec", "crowdsec"),
                      ("bouncer", "crowdsec-firewall-bouncer")]:
        state[key] = command("systemctl", "is-active", "--quiet", unit + ".service") is not None
    state["ready"] = ready(port, viewer)
    if not name:
        try:
            name = Path("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.id").read_text().strip()
        except OSError:
            name = ""
    try:
        rows = json.loads(command("cscli", "bouncers", "list", "-o", "json") or b"[]")
        state["recent_pull"] = polling(rows, name, datetime.now(timezone.utc))
    except ValueError:
        state["recent_pull"] = False
    for key, family, table in [("ipv4_input_drop", "ip", "crowdsec"),
                               ("ipv6_input_drop", "ip6", "crowdsec6")]:
        try:
            data = json.loads(command("nft", "-j", "-t", "list", "table", family, table) or b"{}")
            state[key] = input_drop(data, family, table, table + "-blacklists")
        except (ValueError, KeyError, TypeError, AttributeError):
            state[key] = False
    return state


if __name__ == "__main__":
    module = AnsibleModule(argument_spec={
        "bouncer_name": {"type": "str", "default": ""},
        "port": {"type": "int", "default": 8088},
        "viewer": {"type": "path"}
    }, supports_check_mode=True)
    if not 1 <= module.params["port"] <= 65535:
        module.fail_json(msg="Invalid local console port")
    module.exit_json(changed=False, evidence=report(module.params["bouncer_name"],
                                                  module.params["port"], module.params["viewer"]))
