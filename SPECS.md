# Hardware specs — usage.lan

AEGIS SOC was developed and tested on this machine. Every MiB matters.

## Host

| Item | Value |
|------|-------|
| Hostname | usage.lan |
| OS | Fedora Linux 44 (Workstation Edition) |
| Kernel | 7.2.11-200.fc44.x86_64 |
| Architecture | x86_64 |

## CPU

| Item | Value |
|------|-------|
| Model | Intel(R) Pentium(R) CPU G3260 @ 3.30GHz |
| Cores | 2 |
| Threads | 2 |
| Sockets | 1 |
| Threads per core | 1 |

## Memory

| Item | Value |
|------|-------|
| Total RAM | 15 GiB |
| Typically used | ~8.6 GiB |
| Typically free | ~231 MiB |
| Swap | 8 GiB (typically ~5.9 GiB used) |

**Warning:** This machine is memory-constrained. Do not run all 36 Vigil services. Use the lightweight profile.

## Disk

| Item | Value |
|------|-------|
| Root filesystem | /dev/sda3, 110 GiB |
| Used | 87 GiB (80%) |
| Available | 22 GiB |

## Network

| Interface | Address |
|-----------|---------|
| LAN | 192.168.1.54 |
| Tailscale | 100.81.255.116 |
| Docker bridge | 172.17.0.1 |
| Podman bridge | 172.19.0.1 |

## Tools

| Tool | Version |
|------|---------|
| Docker CE | 29.10.2 |
| Podman | 5.8.9 |
| Go | 1.26.12 |
| Tor | 127.0.0.1:9050 (may not be running — check before destructive ops) |
| ARTEX | /home/dylan/ARTEX (API on :8787) |

## Implications for AEGIS SOC

- Keep the Go integration engine small (30–100 MiB target)
- CrowdSec: 100–300 MiB target
- Vigil SOC Lite: 1–3 GiB target (test actual minimum footprint)
- Combined target: ~1.2–3.5 GiB
- Use resource-aware modes (economy/critical/offline) when host is overloaded
