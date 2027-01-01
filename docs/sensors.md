# choose your Linux monitoring setup

| what you want | start here |
| --- | --- |
| file changes, selected system events and TCP pressure | [run ALYA](../README.md#run-locally) and [verify the baseline](host-monitoring.md). no Docker or model key required. |
| process and container alerts plus passive network detection | [install the stack](#install-the-stack) to start ALYA and both sensors. |
| an isolated server or multiple machines | [make a complete kit](#one-download-for-several-servers) on a trusted machine of the same architecture. |
| already running Falco or Suricata | [use existing services](#use-existing-services) to avoid duplicate capture and alerts. |
| malware scanning | [add ClamAV separately](#add-clamav-separately). |

if you're already running Falco or Suricata, skip straight to [existing services](#use-existing-services). no point running two copies and wondering why you're getting the same damn alert twice

## install the stack

these examples use v0.17.0. [check the migration steps](#upgrading-to-v0150) before replacing an existing installation

use a trusted Linux release from v0.11.0 onward. if building from source, run `./scripts/build.sh` as a normal user first. verify the download and keep the extracted directory away from other writers. the installer runs with administrator permissions

check for systemd, systemd-journald, Python 3.9+ at /usr/bin/python3, a running local rootful Docker engine managed by docker.service, and a kernel with BTF and modern eBPF support. review [host prerequisites and capabilities](#start-both-sensors) before choosing an interface. ALYA can pick the interface for you if there's exactly one IPv4 default interface. only monitor traffic you are authorized to inspect

```bash
sudo ./scripts/install
# Or select a device explicitly on the first run
# sudo ./scripts/install --interface eno1
sudo systemctl status alya-soc.service --no-pager
sudo /opt/alya-sensors/scripts/sensors status
```

the installer enables Docker at boot and starts both containers with Docker's unless-stopped policy. it installs the ALYA binary at `/usr/local/bin/alya`, the systemd unit, a journal access drop-in and the example config at `/etc/alya-soc/config.json`. it enables and restarts the service. the service has **broad read access to system logs** through systemd-journal. it never receives the Docker socket. the setup doesn't install CrowdSec, firewall rules, Vigil, model credentials or ClamAV

with the shipped config, open http://127.0.0.1:8088/ locally. the default operator credential is in `/var/lib/alya-soc/data/events.json.access/operator`. keep it private. check [delivery](#verify-delivery) before relying on the panel. the installer checks initial startup only. if a later step fails, earlier changes can remain active

for existing installations, back up state first. reinstalling replaces the binary, preserves existing config, unit and journal drop-in files and leaves explicit false settings alone. inspect customized service paths and ensure `scan_host_journal` is enabled. managed files and mounts live under `/opt/alya-sensors`. keep this directory in place. you can remove the extracted release after verifying startup. A previous checkout-based sensor pair needs `./scripts/sensors down` from the old checkout before migration. plan for a monitoring gap

use `sudo ./scripts/install --core-only` for existing native sensors or hosts without Docker. this skips the Docker and journal grant steps. it leaves existing grants and containers alone. check journal permissions separately. to disable both readers set `scan_host_journal` and `scan_ssh_journal` to false in the active configuration and restart ALYA

## managed sensor watchdog

full and offline installs from v0.17.0 enable `alya-watchdog.timer` and take an initial sample. upgrade an existing full installation by backing up state and rerunning the full installer. A binary swap alone leaves the watchdog off. Core-only installs skip setup and leave any previously installed timer and drop-in in place

so how does ALYA know if a sensor died? every minute a separate systemd job runs as root and checks the two named containers against the expected sensor label, pinned image ID, process state and Docker health when available. the Docker socket grants administrator-level control. keep the job, its Python file and the pin manifest under administrator ownership. the ALYA service only reads the timestamp and fixed status names from `/run/alya-watchdog/status.json`. it needs no Docker group membership. container state is visible to local users

open **Host monitoring** or use **Check sensors** in local chat. a stopped, paused, restarting, unexpected or unavailable sensor, a failed health check or a missing, future-dated or older-than-three-minute sample makes `/-/ready` return 503. recovery is automatic after a fresh good sample. both say running? good. you can still miss traffic tho. verify [delivery](#start-both-sensors) independently. the job never restarts containers, contacts a model or modifies firewall rules

if readiness fails, inspect these on the host. check Docker access and the pins for an unexpected identity. A stale sample points to the timer, job or host clock

```bash
sudo systemctl status alya-watchdog.timer
sudo journalctl -u alya-watchdog.service -n 20 --no-pager
sudo /opt/alya-sensors/scripts/sensors status
sudo systemctl start alya-watchdog.service
cat /run/alya-watchdog/status.json
```

if permanently retiring the pair, disable the timer with `sudo systemctl disable --now alya-watchdog.timer`, move `/etc/systemd/system/alya-soc.service.d/40-watchdog.conf` outside the drop-in directory, then run `sudo systemctl daemon-reload` and `sudo systemctl restart alya-soc`. A full reinstall restores the managed watchdog files

## one download for several servers

On a connected same-architecture Linux Docker host, start from a clean verified archive with its unmodified example config. Make a private transfer kit including the binary, scripts, Docker images, rules and notices.

```bash
./scripts/offline-kit
```

Transfer the printed tar file privately. Compare its SHA-256 digest against the printed value through an independent trusted channel before extraction. Keep the kit private and review [redistribution requirements](../THIRD-PARTY-LICENSES.md#sensor-images-and-rules). The target needs the same prerequisites, including Docker. On a fresh amd64 target run the commands below. For arm64 use the exact filename printed by the build.

```bash
umask 077
mkdir alya-install
tar --no-same-owner -xf alya-offline-x86_64.tar -C alya-install
cd alya-install
sudo ./scripts/install --offline --interface eno1
```

replace eno1 with the selected device. the first offline setup imports the cache into /opt/alya-sensors. repeats reuse that cache. if importing a replacement, stop the sensors and move the old cache aside first. keep enough disk space for the tar file, extracted copy, installed cache and Docker layers. offline mode prevents sensor downloads. it doesn't disable previously configured feeds or provider traffic

**Already running ALYA separately?** the rest of this guide covers standalone sensors. for installer-managed containers replace `./scripts/sensors` in lifecycle commands with `sudo /opt/alya-sensors/scripts/sensors`. use the original release directory for building kits

## start both sensors

use a Linux amd64 or arm64 host you administer with Python 3.9+, local rootful Docker engine, systemd-journald and a modern eBPF-capable kernel with BTF. allow space for two images, rules and Docker layers. an offline archive needs additional space. check memory and CPU under normal load before leaving the pair enabled

run these checks as a trusted Docker administrator from a persistent checkout. Docker access is powerful enough to control the host. keep it away from the ALYA service account

```bash
docker info --format '{{.LoggingDriver}} {{.Plugins.Log}}'
test -r /sys/kernel/btf/vmlinux && echo 'BTF available'
test -S /run/systemd/journal/socket && echo 'journal socket present'
ip -brief link
ip route show default
```

check for `journald` in the available log drivers. pick the interface carrying traffic you are authorized to monitor. with one default IPv4 interface the helper selects it automatically. for a VPN, bridge, multiple routes or IPv6-only host, specify the intended device explicitly, for example `./scripts/sensors up --interface eno1`

```bash
./scripts/sensors up
./scripts/sensors status
```

the first run pulls [pinned images](../deploy/sensors/images.json), stages Suricata's stock configuration, fetches Emerging Threats Open rules via suricata-update and validates both engines' rules. use `./scripts/sensors prepare` to do just that without starting capture. subsequent starts reuse Docker's images and the private `sensor-cache/` directory. leave the checkout in place. Docker needs those bind mounts after reboot

Docker restarts the pair unless stopped. enable Docker at boot if that fits your deployment. start [ALYA separately](../README.md#run-locally) under its own unprivileged account. the Go service never launches Docker. the sensors keep running while ALYA is stopped

Falco uses modern eBPF with BPF, PERFMON, SYS_RESOURCE and SYS_PTRACE capabilities, read-only host process and BTF mounts and no network. Suricata uses host networking and NET_RAW for passive AF_PACKET capture on one interface with promiscuous mode disabled. both have read-only root filesystems. neither receives the Docker socket or ALYA provider credentials. these capabilities are sensitive even with those limits

## verify delivery

1. wait for rule loading to finish. the startup check covers only the first few seconds. inspect both logs and repeat status after a minute. look for driver errors, capture errors, repeated restarts or dropped events
2. check journal delivery locally. the commands below may show private host or network details. keep the output private
3. confirm the ALYA service can read the same entries. keep `scan_host_journal` enabled. check **Host monitoring → Show host findings** after the next scheduled scan (15 minutes by default). compare a known sensor event with its [accepted format](host-monitoring.md#journal-and-external-tools). startup messages alone won't create findings

```bash
docker logs --tail 30 alya-falco
docker logs --tail 30 alya-suricata
docker stats --no-stream alya-falco alya-suricata
journalctl --since '30 min ago' CONTAINER_NAME=alya-falco -o cat -n 10
journalctl --since '30 min ago' CONTAINER_NAME=alya-suricata -o cat -n 10
```

for the supplied systemd unit, the optional drop-in below gives ALYA **broad read access to the system journal**, including unrelated services. use only if that access is acceptable. otherwise keep journal checks disabled or arrange appropriately restricted access

```bash
sudo install -D -m 0644 deploy/sensors/journal-access.conf /etc/systemd/system/alya-soc.service.d/30-journal.conf
sudo systemctl daemon-reload
sudo systemctl restart alya-soc.service
systemctl show alya-soc.service -p SupplementaryGroups
```

to revoke this grant remove just that drop-in, reload systemd and restart the service. check for other grants too

**No findings?** check the selected interface, service permissions, journal retention and rate limits. Falco emits warnings and higher. Suricata sends EVE alerts to stdout. normal packets, encrypted content, unmatched activity and traffic outside that interface can all leave the panel empty. A running container proves neither event delivery nor protection. for blocking, verify CrowdSec and its bouncer independently

**BTF or capture denied?** check kernel, VM and container policy with the host administrator. avoid privileged mode. use supported native sensors or stick to the built-in checks if the platform restricts monitoring

## prepare an offline copy

on a trusted connected Linux machine with Docker and the target architecture, use the same ALYA revision as the target

```bash
./scripts/sensors bundle
(cd sensor-cache && sha256sum -c SHA256SUMS)
tar -cf ../alya-sensors.tar sensor-cache
sha256sum ../alya-sensors.tar
```

Transfer just that archive privately. Verify its digest through a separate trusted channel before extracting. The included checksums detect corruption but anyone replacing the archive can replace them too. Keep credentials, live queues and local configs out of transfers. Review [sensor redistribution terms](../THIRD-PARTY-LICENSES.md#sensor-images-and-rules) before sharing anything outside your deployment.

on the destination, place the archive one directory above a matching checkout with no existing sensor-cache. as the local Docker administrator run these commands, substituting the chosen interface

```bash
umask 077
tar --no-same-owner -xf ../alya-sensors.tar
(cd sensor-cache && sha256sum -c SHA256SUMS)
./scripts/sensors prepare --offline
./scripts/sensors up --offline --interface eno1
```

offline mode refuses missing images or rules instead of downloading them. it applies to the helper. review any separately configured ALYA provider, feed and integration settings for disconnected environments

## updates and removal

the rules are cached until you refresh them. schedule a maintenance window for updates. while stopped, the pair can't record new events. on a connected machine use the following sequence, repeating any interface override on startup

```bash
./scripts/sensors down
./scripts/sensors refresh
./scripts/sensors up
```

refresh replaces Suricata rules after validation. for offline hosts, rebuild the bundle on the connected machine and repeat the transfer with the old cache moved aside. engine and packaged Falco rule changes follow image pins. stop the pair before updating the checkout, then prepare and start again. if the generated stock configuration differs, move the indicated config directory aside while stopped and rerun setup. retain the previous trusted revision and cache until verification passes

to remove the pair, run `./scripts/sensors down`. this removes the managed containers and keeps cached files and images for reuse. it leaves ALYA, the journal drop-in and native services alone

## use existing services

skip the pair if you manage your own engines. configure Falco JSON and Suricata EVE alert output to reach journald under the [recognized names](host-monitoring.md#journal-and-external-tools). A standalone eve.json file won't be read. check one known alert per source end to end. the helper manages both containers together

## add ClamAV separately

install [ClamAV](https://docs.clamav.net/manual/Installing.html) from a trusted distribution source. configure freshclam updates and verify database freshness. choose scheduled scans of selected upload directories or on-access scanning according to your workload. start with reporting only and review detections before quarantining files. confirm a detection ending in ` FOUND` reaches the journal from a recognized ClamAV source. ALYA neither starts scans nor updates antivirus databases

## upgrading to v0.15.0

this release changes integration names. expect some downtime. keep the last release around in case you need to roll back

1. pause deliveries. use the old sensor helper to stop and remove its managed containers with `down` before replacing it. stop the old service. back up its config, unit, overrides, private credentials and entire state directory, including hidden files. record the original paths and permissions
2. if the unit is already `alya-soc.service`, keep its paths. otherwise disable the old unit and move it and its drop-ins outside the systemd search path. with the service stopped, migrate configuration to `/etc/alya-soc` and state to `/var/lib/alya-soc`. for systemd DynamicUser, preserve the private backing directory under `/var/lib/private` and update the public symlink accordingly. never merge two queues or start both services. review any absolute paths and custom permissions before continuing
3. rename the local override to `configs/alya.local.json`. change provider and Vigil environment prefixes to `ALYA_`, including systemd drop-ins. start with `ALYA_PROVIDER_DIR=off` and remove inherited model settings. for existing data set `require_existing_state` to true and confirm the queue path before restarting
4. update signed webhook clients to `X-Alya-Timestamp` and `X-Alya-Signature`, update custom console clients to `X-Alya-*`, and reload open tabs. change metric selectors to `alya_*`. update both the CrowdSec notification name and its profile reference if using the new `alya_local` example
5. reinstall using the instructions above. verify readiness, known event IDs, reader access and sensor delivery before resuming notifications or enabling a provider. if verification fails, stop the new service and restore the matching old binaries, units, configuration and state together
