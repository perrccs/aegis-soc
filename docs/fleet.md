# Manage a fleet with Ansible

Each server keeps its own ALYA queue, credentials and local dashboard. The controller checks readiness and manages deployments over SSH. No public listener or central log database is required.

Use a trusted controller with Ansible Core 2.20. Start with existing Linux installations using the [systemd service](../deploy/alya-soc.service), Python 3, verified SSH host keys and authorized privilege escalation. Keep the real inventory outside Git.

```bash
mkdir -p local
cp deploy/fleet/inventory.example.yml local/hosts.yml
# Edit local/hosts.yml to list your own hosts first.
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml
```

By default the playbook only reads state. Each host reports ALYA, CrowdSec and bouncer service activity, authenticated readiness, a recent non-revoked bouncer pull (within 120 seconds), and IPv4 and IPv6 input drop rules. False can mean evidence was unavailable. Check the individual console for alerts. The local viewer password stays on its server.

Before rolling out v0.15.0, [migrate each host](sensors.md#upgrading-to-v0150) to the ALYA service layout. Rename the inventory group to `alya` and use the `alya_` variable prefix. Run status first and confirm every expected host appears.

Override inventory variables as needed. Defaults are `alya_port=8088` and `alya_viewer=/var/lib/alya-soc/data/events.json.access/viewer`. Set `alya_bouncer_name` to the exact registration from `cscli bouncers list` if the package registration ID file is unavailable.

## Enable enforcement on one host first

Use Debian or Ubuntu with a working local CrowdSec API and the [official package repository](https://docs.crowdsec.net/u/getting_started/installation/linux/). Review current decisions, protect your management address in CrowdSec and confirm out-of-band console access before proceeding. ALYA allowlists do not affect CrowdSec. Installing the package can block traffic immediately.

```bash
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml --limit web01 --tags enforce -e alya_confirm_firewall=true
```

The stock nftables bouncer applies CrowdSec decisions independently of ALYA. No model receives firewall privileges. The play stops on missing evidence. For an IPv4-only deployment use `-e alya_require_ipv6=false`. Empty decision feeds may have no rule yet. Custom tables, set-only mode and proxy bouncers require separate verification.

Check `sudo cscli decisions list`, `sudo cscli bouncers list` and `sudo nft list ruleset` on that host. Confirm an expected decision reaches the right set and verify packet handling from a controlled test client. An installed rule alone cannot prove end-to-end blocking. Check forwarding and container paths separately. A failed check leaves the installed bouncer in place. Use console access and your firewall recovery plan if connectivity changes. Expand the limit only after verification.

## Rolling binary updates

Back up the queue, access files and configuration while stopped. Restart and confirm readiness. Verify the [release archive](https://github.com/perrccs/alya-soc/releases) against SHA256SUMS before extracting. Use the absolute controller path and digest of the extracted executable. Group machines by architecture.

```bash
binary="$PWD/alya"
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml --limit web01 --tags upgrade \
  -e "alya_binary=$binary" -e "alya_binary_sha256=$(sha256sum "$binary" | cut -d' ' -f1)"
```

The play replaces one binary at a time, checks readiness and attempts to restore the previous binary if restart or readiness fails. It stops on failure. Rollback cannot restore data or fix an unreachable host.
