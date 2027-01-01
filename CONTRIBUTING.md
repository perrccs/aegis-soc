# contributing to ALYA

found something weird? send the smallest example that still breaks. idc if the setup looks messy, i just need to be able to run it. if it could expose private data, bypass access checks or affect someone’s server, follow [SECURITY.md](SECURITY.md#report-a-vulnerability) privately.

## before opening an issue

- check the [release notes](CHANGELOG.md) and search existing issues
- include the output of `./alya --version`, your Linux distribution and architecture
- use made-up alerts and documentation addresses like `192.0.2.10`. leave out real logs, API keys, usernames, private endpoints, queue files and screenshots with identifying details

## changing the code

1. fork the repo, clone your fork and create a branch from the latest `main`
2. use Linux with the [Go version in go.mod](go.mod) and a C compiler for the race detector
3. keep each pull request focused. for a bug, add a test that reproduces it before the fix
4. format changed Go files with `gofmt` and run the checks from the repository root

```bash
./scripts/check.sh
./scripts/package.sh
git diff --check
git status --short
```

use the [local lab](README.md#run-locally) for delivery changes. keep providers off and use synthetic events. for dashboard changes check both themes and a narrow screen. for sensor changes explain which checks ran offline and which needed a real host.

## sending a pull request

aim the PR at `main`. tell me what changed. does it call anything new, need more permissions or write to disk? did the defaults change? if i need to do anything on upgrade, put that in the PR too. update the guide if someone needs to do anything differently.

check your commit email before pushing. use your GitHub noreply address if you want it private. make sure you can contribute the code under the [MIT license](LICENSE) and preserve [third-party notices](THIRD-PARTY-LICENSES.md).

building a release? `./scripts/release.sh` packages whatever's committed at `HEAD` for Linux amd64 and arm64. it includes the example config, notices and SHA-256 checksums. review the commit and check both archives before publishing. uncommitted fixes won't make it in
