# Choose your Linux monitoring setup

| What you want | Start here |
| --- | --- |
| File changes, selected system events and TCP pressure | [Run ALYA](../README.md#run-locally) and [verify the baseline](host-monitoring.md). No Docker or model key required. |
| Process and container alerts plus passive network detection | [Install the stack](#install-the-stack) to start ALYA and both sensors. |
| An isolated server or multiple machines | [Make a complete kit](#one-download-for-several-servers) on a trusted machine of the same architecture. |
| Already running Falco or Suricata | [Use existing services](#use-existing-services) to avoid duplicate capture and alerts. |
| Malware scanning | [Add ClamAV separately](#add-clamav-separately). |

## Install the stack

These examples use v0.17.0. [Check the migration steps](#upgrading-to-v0150) before replacing an existing installation.

Use a trusted Linux release from v0.11.0 onward. If building from source, run `./scripts/build.sh` as a normal user first. Verify the download and keep the extracted directory away from other writers. The installer runs with administrator permissions.

Check for systemd, systemd-journald, Python 3.9+ at /usr/bin/python3, a running local rootful Docker Engine managed by docker.service, and a kernel with BTF and modern eBPF support. Review [host prerequisites and capabilities](#start-both-sensors) before choosing an interface. The automatic choice is the sole IPv4 default interface. Only monitor traffic you are authorized to inspect.

```bash
sudo ./scripts/install
# Or select a device explicitly on the first run
# sudo ./scripts/install --interface eno1
sudo systemctl status alya-soc.service --no-pager
sudo /opt/alya-sensors/scripts/sensors status
```

The installer enables Docker at boot and starts both containers with Docker's unless-stopped policy. It installs the ALYA binary at `/usr/local/bin/alya`, the systemd unit, a journal access drop-in and the example config at `/etc/alya-soc/config.json`. It enables and restarts the service. The service has **broad read access to system logs** through systemd-journal. It never receives the Docker socket. The setup does not install CrowdSec, firewall rules, Vigil, model credentials or ClamAV.

With the shipped config, open http://127.0.0.1:8088/ locally. The default operator credential is in `/var/lib/alya-soc/data/events.json.access/operator`. Keep it private. Check [delivery](#verify-delivery) before relying on the panel. The installer checks initial startup only. If a later step fails, earlier changes can remain active.

For existing installations, back up state first. Reinstalling replaces the binary, preserves existing config, unit and journal drop-in files and leaves explicit false settings alone. Inspect customized service paths and ensure `scan_host_journal` is enabled. Managed files and mounts live under `/opt/alya-sensors`. Keep this directory in place. You can remove the extracted release after verifying startup. A previous checkout-based sensor pair needs `./scripts/sensors down` from the old checkout before migration. Plan for a monitoring gap.

Use `sudo ./scripts/install --core-only` for existing native sensors or hosts without Docker. This skips the Docker and journal grant steps. It leaves existing grants and containers alone. Check journal permissions separately. To disable both readers set `scan_host_journal` and `scan_ssh_journal` to false in the active configuration and restart ALYA.

## Managed sensor watchdog

Full and offline installs from v0.17.0 enable `alya-watchdog.timer` and take an initial sample. Upgrade an existing full installation by backing up state and rerunning the full installer. A binary swap alone leaves the watchdog off. Core-only installs skip setup and leave any previously installed timer and drop-in in place.

Every minute a separate root systemd job checks the two named containers against the expected sensor label, pinned image ID, process state and Docker health when available. The Docker socket grants administrator-level control. Keep the job, its Python file and the pin manifest under administrator ownership. The ALYA service only reads the timestamp and fixed status names from `/run/alya-watchdog/status.json`. It needs no Docker group membership. Container state is visible to local users.

Open **Host monitoring** or use **Check sensors** in local chat. A stopped, paused, restarting, unexpected or unavailable sensor, a failed health check or a missing, future-dated or older-than-three-minute sample makes `/-/ready` return 503. Recovery is automatic after a fresh good sample. A running process can still miss traffic. Verify [delivery](#start-both-sensors) independently. The job never restarts containers, contacts a model or modifies firewall rules.

If readiness fails, inspect these on the host. Check Docker access and the pins for an unexpected identity. A stale sample points to the timer, job or host clock.

```bash
sudo systemctl status alya-watchdog.timer
sudo journalctl -u alya-watchdog.service -n 20 --no-pager
sudo /opt/alya-sensors/scripts/sensors status
sudo systemctl start alya-watchdog.service
cat /run/alya-watchdog/status.json
```

If permanently retiring the pair, disable the timer with `sudo systemctl disable --now alya-watchdog.timer`, move `/etc/systemd/system/alya-soc.service.d/40-watchdog.conf` outside the drop-in directory, then run `sudo systemctl daemon-reload` and `sudo systemctl restart alya-soc`. A full reinstall restores the managed watchdog files.

## One download for several servers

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

Replace eno1 with the selected device. The first offline setup imports the cache into /opt/alya-sensors. Repeats reuse that cache. If importing a replacement, stop the sensors and move the old cache aside first. Keep enough disk space for the tar file, extracted copy, installed cache and Docker layers. Offline mode prevents sensor downloads. It does not disable previously configured feeds or provider traffic.

**Already running ALYA separately?** The rest of this guide covers standalone sensors. For installer-managed containers replace `./scripts/sensors` in lifecycle commands with `sudo /opt/alya-sensors/scripts/sensors`. Use the original release directory for building kits.

## Start both sensors

Use a Linux amd64 or arm64 host you administer with Python 3.9+, local rootful Docker Engine, systemd-journald and a modern eBPF-capable kernel with BTF. Allow space for two images, rules and Docker layers. An offline archive needs additional space. Check memory and CPU under normal load before leaving the pair enabled.

Run these checks as a trusted Docker administrator from a persistent checkout. Docker access is powerful enough to control the host. Keep it away from the ALYA service account.

```bash
docker info --format '{{.LoggingDriver}} {{.Plugins.Log}}'
test -r /sys/kernel/btf/vmlinux && echo 'BTF available'
test -S /run/systemd/journal/socket && echo 'journal socket present'
ip -brief link
ip route show default
```

Check for `journald` in the available log drivers. Pick the interface carrying traffic you are authorized to monitor. With one default IPv4 interface the helper selects it automatically. For a VPN, bridge, multiple routes or IPv6-only host, specify the intended device explicitly, for example `./scripts/sensors up --interface eno1`.

```bash
./scripts/sensors up
./scripts/sensors status
```

The first run pulls [pinned images](../deploy/sensors/images.json), stages Suricata's stock configuration, fetches Emerging Threats Open rules via suricata-update and validates both engines' rules. Use `./scripts/sensors prepare` to do just that without starting capture. Subsequent starts reuse Docker's images and the private `sensor-cache/` directory. Leave the checkout in place. Docker needs those bind mounts after reboot.

Docker restarts the pair unless stopped. Enable Docker at boot if that fits your deployment. Start [ALYA separately](../README.md#run-locally) under its own unprivileged account. The Go service never launches Docker. The sensors keep running while ALYA is stopped.

Falco uses modern eBPF with BPF, PERFMON, SYS_RESOURCE and SYS_PTRACE capabilities, read-only host process and BTF mounts and no network. Suricata uses host networking and NET_RAW for passive AF_PACKET capture on one interface with promiscuous mode disabled. Both have read-only root filesystems. Neither receives the Docker socket or ALYA provider credentials. These capabilities are sensitive even with those limits.

## Verify delivery

1. Wait for rule loading to finish. The startup check covers only the first few seconds. Inspect both logs and repeat status after a minute. Look for driver errors, capture errors, repeated restarts or dropped events.
2. Check journal delivery locally. The commands below may show private host or network details. Keep the output private.
3. Confirm the ALYA service can read the same entries. Keep `scan_host_journal` enabled. Check **Host monitoring → Show host findings** after the next scheduled scan (15 minutes by default). Compare a known sensor event with its [accepted format](host-monitoring.md#journal-and-external-tools). Startup messages alone won't create findings.

```bash
docker logs --tail 30 alya-falco
docker logs --tail 30 alya-suricata
docker stats --no-stream alya-falco alya-suricata
journalctl --since '30 min ago' CONTAINER_NAME=alya-falco -o cat -n 10
journalctl --since '30 min ago' CONTAINER_NAME=alya-suricata -o cat -n 10
```

For the supplied systemd unit, the optional drop-in below gives ALYA **broad read access to the system journal**, including unrelated services. Use only if that access is acceptable. Otherwise keep journal checks disabled or arrange appropriately restricted access.

```bash
sudo install -D -m 0644 deploy/sensors/journal-access.conf /etc/systemd/system/alya-soc.service.d/30-journal.conf
sudo systemctl daemon-reload
sudo systemctl restart alya-soc.service
systemctl show alya-soc.service -p SupplementaryGroups
```

To revoke this grant remove just that drop-in, reload systemd and restart the service. Check for other grants too.

**No findings?** Check the selected interface, service permissions, journal retention and rate limits. Falco emits warnings and higher. Suricata sends EVE alerts to stdout. Normal packets, encrypted content, unmatched activity and traffic outside that interface can all leave the panel empty. A running container proves neither event delivery nor protection. For blocking, verify CrowdSec and its bouncer independently.

**BTF or capture denied?** Check kernel, VM and container policy with the host administrator. Avoid privileged mode. Use supported native sensors or stick to the built-in checks if the platform restricts monitoring.

## Prepare an offline copy

On a trusted connected Linux machine with Docker and the target architecture, use the same ALYA revision as the target.

```bash
./scripts/sensors bundle
(cd sensor-cache && sha256sum -c SHA256SUMS)
tar -cf ../alya-sensors.tar sensor-cache
sha256sum ../alya-sensors.tar
```

Transfer just that archive privately. Verify its digest through a separate trusted channel before extracting. The included checksums detect corruption but anyone replacing the archive can replace them too. Keep credentials, live queues and local configs out of transfers. Review [sensor redistribution terms](../THIRD-PARTY-LICENSES.md#sensor-images-and-rules) before sharing anything outside your deployment.

On the destination, place the archive one directory above a matching checkout with no existing sensor-cache. As the local Docker administrator run these commands, substituting the chosen interface.

```bash
umask 077
tar --no-same-owner -xf ../alya-sensors.tar
(cd sensor-cache && sha256sum -c SHA256SUMS)
./scripts/sensors prepare --offline
./scripts/sensors up --offline --interface eno1
```

Offline mode refuses missing images or rules instead of downloading them. It applies to the helper. Review any separately configured ALYA provider, feed and integration settings for disconnected environments.

## Updates and removal

The rules are cached until you refresh them. Schedule a maintenance window for updates. While stopped, the pair cannot record new events. On a connected machine use the following sequence, repeating any interface override on startup.

```bash
./scripts/sensors down
./scripts/sensors refresh
./scripts/sensors up
```

Refresh replaces Suricata rules after validation. For offline hosts, rebuild the bundle on the connected machine and repeat the transfer with the old cache moved aside. Engine and packaged Falco rule changes follow image pins. Stop the pair before updating the checkout, then prepare and start again. If the generated stock configuration differs, move the indicated config directory aside while stopped and rerun setup. Retain the previous trusted revision and cache until verification passes.

To remove the pair, run `./scripts/sensors down`. This removes the managed containers and keeps cached files and images for reuse. It leaves ALYA, the journal drop-in and native services alone.

## Use existing services

Skip the pair if you manage your own engines. Configure Falco JSON and Suricata EVE alert output to reach journald under the [recognized names](host-monitoring.md#journal-and-external-tools). A standalone eve.json file won't be read. Check one known alert per source end to end. The helper manages both containers together.

## Add ClamAV separately

Install [ClamAV](https://docs.clamav.net/manual/Installing.html) from a trusted distribution source. Configure freshclam updates and verify database freshness. Choose scheduled scans of selected upload directories or on-access scanning according to your workload. Start with reporting only and review detections before quarantining files. Confirm a detection ending in ` FOUND` reaches the journal from a recognized ClamAV source. ALYA neither starts scans nor updates antivirus databases.

## Upgrading to v0.15.0

This release changes integration names. Plan downtime and keep the previous release available for rollback.

1. Pause deliveries. Use the old sensor helper to stop and remove its managed containers with `down` before replacing it. Stop the old service. Back up its config, unit, overrides, private credentials and entire state directory, including hidden files. Record the original paths and permissions.
2. If the unit is already `alya-soc.service`, keep its paths. Otherwise disable the old unit and move it and its drop-ins outside the systemd search path. With the service stopped, migrate configuration to `/etc/alya-soc` and state to `/var/lib/alya-soc`. For systemd DynamicUser, preserve the private backing directory under `/var/lib/private` and update the public symlink accordingly. Never merge two queues or start both services. Review any absolute paths and custom permissions before continuing.
3. Rename the local override to `configs/alya.local.json`. Change provider and Vigil environment prefixes to `ALYA_`, including systemd drop-ins. Start with `ALYA_PROVIDER_DIR=off` and remove inherited model settings. For existing data set `require_existing_state` to true and confirm the queue path before restarting.
4. Update signed webhook clients to `X-Alya-Timestamp` and `X-Alya-Signature`, update custom console clients to `X-Alya-*`, and reload open tabs. Change metric selectors to `alya_*`. Update both the CrowdSec notification name and its profile reference if using the new `alya_local` example.
5. Reinstall using the instructions above. Verify readiness, known event IDs, reader access and sensor delivery before resuming notifications or enabling a provider. If verification fails, stop the new service and restore the matching old binaries, units, configuration and state together.
