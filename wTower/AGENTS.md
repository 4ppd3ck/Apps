# wTower

Privacy (camera/mic/file) & network activity monitor with a local dashboard.
Go server (`wtower` package) + embedded web UI; entrypoint `cmd/wtower`
(diagnostic CLI: `cmd/landiag`). See `../AGENTS.md` for workspace rules and
`Appdeck/AUTHORING.md` for the launcher contract.

## Layout
- `app.json` — launcher manifest (binary `wtower`, tray toggle hits `/api/blocks`).
- `cmd/wtower/`, `cmd/landiag/` — `main` packages; `cmd/wtower` is also the
  LAN-helper binary (`--lan-snapshot` flag, see `landiscovery_darwin.go`).
- `web/` — dashboard UI, embedded via `//go:embed web` in `server.go` (a disk
  `web/` dir still wins for dev).
- `scripts/` — privileged helper/grant shell scripts, embedded via `grant.go`
  and materialized beside the config at startup.
- `data/` — **runtime state**: `monitor.db` (+ `-shm`/`-wal`) is the live
  SQLite store; never edit or commit it.
- `data/blocklists`, `data/dnsblocklists` — DATASET: multi-MB blocklist dumps.
  Grep them, never stream-read.
- Platform-specific code lives in `_unix` / `_windows` / `_darwin` /
  `_other` sibling files (build tags) — keep platform edits in the right sibling.

## Package map (after the 2026-12 split)
- HTTP: `server.go` (lifecycle), `routes.go` (dispatch), `static.go`,
  `api_get.go`, `api_post.go`, `api_blocks.go`.
- Persistence: `store.go` (schema/migrations/retention), `store_events.go`,
  `store_blocks.go`, `store_traffic.go`, `store_buckets.go`, `store_energy.go`.
- DNS shield: `dnsfilter.go`, `dnsmatch.go`, `dnswire.go`, `dnsops.go`.
- Firewall: `enforcer.go`, `enforcer_helper.go`, `enforcer_iptables.go`,
  `enforcer_cidr.go`, `enforcer_windows_rules.go`.
- Shared context: `context.go` (`Ctx`); tests share helpers from
  `features_test.go` (`testCtx`) and `dnsfilter_test.go` (`newTestShield`) —
  don't split those test files.

## Notes
- The dashboard must answer before slow startup work (firewall reconcile,
  first collector polls) — see the ordering comments in `cmd/wtower/main.go`.
- `go build ./... && go test ./...` must stay green; `gofmt -l .` clean.
