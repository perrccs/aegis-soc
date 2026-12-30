# Third-party licenses and notices

The [MIT license](LICENSE) covers original AEGIS code and documentation. Keep that copyright and permission notice with copies or substantial portions. The [credits](CREDITS.md) identify integrations and design references.

## What goes into the binary

The standard build embeds the AEGIS dashboard and links the Go runtime and standard library. The module has no external Go module dependencies. For [Go 1.26.12](https://github.com/golang/go/tree/go1.26.12), the Go distribution and its bundled golang.org/x packages share the same [BSD 3-Clause license](licenses/go/LICENSE). The [Go patent grant](licenses/go/PATENTS) is included separately.

Run `./scripts/package.sh` on Linux to build a distribution archive with these notices. Keep the notices with the binary. Review the license set again when changing the toolchain, dependencies, build tags or embedded assets.

## Independent services

AEGIS receives CrowdSec notifications and communicates with Vigil through its API. Neither engine is linked into the AEGIS binary. These copies record the upstream terms at the revisions reviewed.

| Project | Upstream revision | Local copy |
| --- | --- | --- |
| CrowdSec | [c3a7328](https://github.com/crowdsecurity/crowdsec/tree/c3a73287ec372692d031e4f87176f9ccdb10ed1f) | [MIT and copyright notice](licenses/crowdsec/LICENSE) |
| Vigil | [9148923](https://github.com/Vigil-SOC/vigil/tree/9148923fbed6232ee4f02cf0266e8a356ac3431d) | [Apache License 2.0](licenses/vigil/LICENSE) and [data/NOTICE](licenses/vigil/data-NOTICE) |

Vigil's notice applies to its datasets. AEGIS does not include those datasets. No modified Apache-licensed upstream files were identified in the connector. If you incorporate upstream material later, retain applicable copyright, license and attribution notices, include the relevant license texts, and prominently mark modified Apache-licensed files. Check the exact version you distribute for additional terms.

## Sensor images and rules

The [sensor helper](scripts/sensors) fetches separate images and rules. The AEGIS source tree and distribution archive exclude the local cache. The offline sensor archive **does contain third-party software**.

- [Falco](https://github.com/falcosecurity/falco) uses Apache 2.0. Check the packaged rules, plugins and image layers separately.
- [Suricata](https://github.com/OISF/suricata) uses GPLv2. The [community image](https://github.com/jasonish/docker-suricata) includes other software too.
- [Emerging Threats Open](https://rules.emergingthreats.net/open/) rules can change independently of the [image pins](deploy/sensors/images.json). Retain notices for the actual rules downloaded.
- ClamAV is installed independently.

Before redistributing a sensor archive, inventory its exact images, layers, rules and licenses. Preserve required notices and license texts, verify redistribution rights and meet applicable corresponding-source obligations for the binaries supplied. The reference copies here alone do not cover an offline sensor archive. Keep the cache out of public AEGIS releases.
