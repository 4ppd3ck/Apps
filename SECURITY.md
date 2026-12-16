# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and included in the latest [AppDeck](https://github.com/4ppd3ck/Appdeck) release.

## Security Model

All apps in this repository are designed to run locally under AppDeck:

- **Loopback by default:** Apps bind to `127.0.0.1` unless explicitly shared on Wi-Fi by the user in AppDeck.
- **Local-only data & zero telemetry:** Monitoring, scanning, and log dashboards (`wTower`, `wHawk`, `wGauge`, `wPurge`, `Token Report`) store and process data strictly on your machine.
- **Safe deletion:** Cleanup tools (`wPurge`, `wGauge`) move files to the OS Trash rather than performing unrecoverable deletion.
- **Launcher protections:** See [AppDeck's SECURITY.md](https://github.com/4ppd3ck/Appdeck/blob/main/SECURITY.md) for details on TLS, DNS-rebinding protection, per-app tokens, and import scanning.

## Reporting a Vulnerability

If you discover a security vulnerability in any app in this repository, please **do not** open a public issue.

Instead, report it privately via:
- **GitHub Private Vulnerability Reporting** on the [4ppd3ck/Apps](https://github.com/4ppd3ck/Apps/security/advisories/new) repository, or
- **Email:** `4ppd3ck@gmail.com`

Please include:
1. The app name and affected file(s)
2. Steps to reproduce or a minimal proof of concept
3. Potential impact

You will receive an acknowledgment as soon as possible, and confirmed issues will be patched promptly.
