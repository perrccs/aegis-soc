# manage a fleet with Ansible

got more than one server? each one keeps its own queue, keys and dashboard. Ansible checks readiness and handles updates over SSH. you don't have to expose the dashboards or dump everybody's logs in one database

use a trusted controller with Ansible Core 2.20. start with existing Linux installations using the [systemd service](../deploy/alya-soc.service), Python 3, verified SSH host keys and authorized privilege escalation. keep the real inventory outside Git

```bash
mkdir -p local
cp deploy/fleet/inventory.example.yml local/hosts.yml
# Edit local/hosts.yml to list your own hosts first.
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml
```

first run? the playbook just checks stuff by default. each host reports ALYA, CrowdSec and bouncer service activity, authenticated readiness, a recent non-revoked bouncer pull (within 120 seconds), and IPv4 and IPv6 input drop rules. got `false`? sometimes that just means the check couldn't get enough info. check the individual console for alerts. the local viewer password stays on its server

before rolling out v0.15.0, [migrate each host](sensors.md#upgrading-to-v0150) to the ALYA service layout. rename the inventory group to `alya` and use the `alya_` variable prefix. run status first and confirm every expected host appears

override inventory variables as needed. defaults are `alya_port=8088` and `alya_viewer=/var/lib/alya-soc/data/events.json.access/viewer`. set `alya_bouncer_name` to the exact registration from `cscli bouncers list` if the package registration ID file is unavailable

## enable enforcement on one host first

use Debian or Ubuntu with a working local CrowdSec API and the [official package repository](https://docs.crowdsec.net/u/getting_started/installation/linux/). review current decisions, protect your management address in CrowdSec and confirm out-of-band console access before proceeding. ALYA allowlists don't affect CrowdSec. installing the package can block traffic immediately

```bash
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml --limit web01 --tags enforce -e alya_confirm_firewall=true
```

the stock nftables bouncer applies CrowdSec decisions independently of ALYA. no model receives firewall privileges. the play stops on missing evidence. for an IPv4-only deployment use `-e alya_require_ipv6=false`. empty decision feeds may have no rule yet. custom tables, set-only mode and proxy bouncers require separate verification

check `sudo cscli decisions list`, `sudo cscli bouncers list` and `sudo nft list ruleset` on that host. confirm an expected decision reaches the right set and verify packet handling from a controlled test client. an installed rule alone can't prove end-to-end blocking. check forwarding and container paths separately. a failed check leaves the installed bouncer in place. use console access and your firewall recovery plan if connectivity changes. expand the limit only after verification

## rolling binary updates

back up the queue, access files and configuration while stopped. restart and confirm readiness. verify the [release archive](https://github.com/perrccs/alya-soc/releases) against SHA256SUMS before extracting. use the absolute controller path and digest of the extracted executable. group machines by architecture

```bash
binary="$PWD/alya"
ansible-playbook -i local/hosts.yml deploy/fleet/site.yml --limit web01 --tags upgrade \
  -e "alya_binary=$binary" -e "alya_binary_sha256=$(sha256sum "$binary" | cut -d' ' -f1)"
```

the play replaces one binary at a time, checks readiness and attempts to restore the previous binary if restart or readiness fails. it stops on failure. rollback can't restore data or fix an unreachable host
