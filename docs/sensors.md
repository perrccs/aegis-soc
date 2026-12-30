# Choose your Linux monitoring setup

| What you want | Start here |
| --- | --- |
| File changes, selected system events and TCP pressure | [Run AEGIS](../README.md#run-locally) and [verify the baseline](host-monitoring.md). No Docker or model key required. |
| Process and container alerts plus passive network detection | [Start both sensors](#start-both-sensors) once on the monitored host. |
| An isolated server or multiple machines | [Prepare an offline copy](#prepare-an-offline-copy) on a trusted machine of the same architecture. |
| Already running Falco or Suricata | [Use existing services](#use-existing-services) to avoid duplicate capture and alerts. |
| Malware scanning | [Add ClamAV separately](#add-clamav-separately). |

## Start both sensors

Use a Linux amd64 or arm64 host you administer with Python 3.9+, local rootful Docker Engine, systemd-journald and a modern eBPF-capable kernel with BTF. Allow space for two images, rules and Docker layers. An offline archive needs additional space. Check memory and CPU under normal load before leaving the pair enabled.

Run these checks as a trusted Docker administrator from a persistent checkout. Docker access is powerful enough to control the host. Keep it away from the AEGIS service account.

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

Docker restarts the pair unless stopped. Enable Docker at boot if that fits your deployment. Start [AEGIS separately](../README.md#run-locally) under its own unprivileged account. The Go service never launches Docker. The sensors keep running while AEGIS is stopped.

Falco uses modern eBPF with BPF, PERFMON, SYS_RESOURCE and SYS_PTRACE capabilities, read-only host process and BTF mounts and no network. Suricata uses host networking and NET_RAW for passive AF_PACKET capture on one interface with promiscuous mode disabled. Both have read-only root filesystems. Neither receives the Docker socket or AEGIS provider credentials. These capabilities are sensitive even with those limits.

## Verify delivery

1. Wait for rule loading to finish. The startup check covers only the first few seconds. Inspect both logs and repeat status after a minute. Look for driver errors, capture errors, repeated restarts or dropped events.
2. Check journal delivery locally. The commands below may show private host or network details. Keep the output private.
3. Confirm the AEGIS service can read the same entries. Keep `scan_host_journal` enabled. Check **Host monitoring → Show host findings** after the next scheduled scan (15 minutes by default). Compare a known sensor event with its [accepted format](host-monitoring.md#journal-and-external-tools). Startup messages alone won't create findings.

```bash
docker logs --tail 30 aegis-falco
docker logs --tail 30 aegis-suricata
docker stats --no-stream aegis-falco aegis-suricata
journalctl --since '30 min ago' CONTAINER_NAME=aegis-falco -o cat -n 10
journalctl --since '30 min ago' CONTAINER_NAME=aegis-suricata -o cat -n 10
```

For the supplied systemd unit, the optional drop-in below gives AEGIS **broad read access to the system journal**, including unrelated services. Use only if that access is acceptable. Otherwise keep journal checks disabled or arrange appropriately restricted access.

```bash
sudo install -D -m 0644 deploy/sensors/journal-access.conf /etc/systemd/system/aegis-soc.service.d/30-journal.conf
sudo systemctl daemon-reload
sudo systemctl restart aegis-soc.service
systemctl show aegis-soc.service -p SupplementaryGroups
```

To revoke this grant remove just that drop-in, reload systemd and restart the service. Check for other grants too.

**No findings?** Check the selected interface, service permissions, journal retention and rate limits. Falco emits warnings and higher. Suricata sends EVE alerts to stdout. Normal packets, encrypted content, unmatched activity and traffic outside that interface can all leave the panel empty. A running container proves neither event delivery nor protection. For blocking, verify CrowdSec and its bouncer independently.

**BTF or capture denied?** Check kernel, VM and container policy with the host administrator. Avoid privileged mode. Use supported native sensors or stick to the built-in checks if the platform restricts monitoring.

## Prepare an offline copy

On a trusted connected Linux machine with Docker and the target architecture, use the same AEGIS revision as the target.

```bash
./scripts/sensors bundle
(cd sensor-cache && sha256sum -c SHA256SUMS)
tar -cf ../aegis-sensors.tar sensor-cache
sha256sum ../aegis-sensors.tar
```

Transfer just that archive privately. Verify its digest through a separate trusted channel before extracting. The included checksums detect corruption but anyone replacing the archive can replace them too. Keep credentials, live queues and local configs out of transfers. Review [sensor redistribution terms](../THIRD-PARTY-LICENSES.md#sensor-images-and-rules) before sharing anything outside your deployment.

On the destination, place the archive one directory above a matching checkout with no existing sensor-cache. As the local Docker administrator run these commands, substituting the chosen interface.

```bash
umask 077
tar --no-same-owner -xf ../aegis-sensors.tar
(cd sensor-cache && sha256sum -c SHA256SUMS)
./scripts/sensors prepare --offline
./scripts/sensors up --offline --interface eno1
```

Offline mode refuses missing images or rules instead of downloading them. It applies to the helper. Review any separately configured AEGIS provider, feed and integration settings for disconnected environments.

## Updates and removal

The rules are cached until you refresh them. Schedule a maintenance window for updates. While stopped, the pair cannot record new events. On a connected machine use the following sequence, repeating any interface override on startup.

```bash
./scripts/sensors down
./scripts/sensors refresh
./scripts/sensors up
```

Refresh replaces Suricata rules after validation. For offline hosts, rebuild the bundle on the connected machine and repeat the transfer with the old cache moved aside. Engine and packaged Falco rule changes follow image pins. Stop the pair before updating the checkout, then prepare and start again. If the generated stock configuration differs, move the indicated config directory aside while stopped and rerun setup. Retain the previous trusted revision and cache until verification passes.

To remove the pair, run `./scripts/sensors down`. This removes the managed containers and keeps cached files and images for reuse. It leaves AEGIS, the journal drop-in and native services alone.

## Use existing services

Skip the pair if you manage your own engines. Configure Falco JSON and Suricata EVE alert output to reach journald under the [recognized names](host-monitoring.md#journal-and-external-tools). A standalone eve.json file won't be read. Check one known alert per source end to end. The helper manages both containers together.

## Add ClamAV separately

Install [ClamAV](https://docs.clamav.net/manual/Installing.html) from a trusted distribution source. Configure freshclam updates and verify database freshness. Choose scheduled scans of selected upload directories or on-access scanning according to your workload. Start with reporting only and review detections before quarantining files. Confirm a detection ending in ` FOUND` reaches the journal from a recognized ClamAV source. AEGIS neither starts scans nor updates antivirus databases.
