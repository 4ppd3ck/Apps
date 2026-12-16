# 🛡️ AppScope Monitor

**See what your computer is really doing — and cut off anything you don't like.**

wTower (AppScope Monitor) is a live dashboard for your Mac, Windows PC, or Linux box that
answers three questions in real time: *who is using my camera and mic?*, *which apps are talking
to the internet (and where)?*, and *how do I block them?* — all on one page, all stored on your
machine, nothing sent anywhere. (The host watchdog lives in the companion **wHawk** app and the
known-IP intel feed in **wGrid** — both split back out.)

| | | |
|---|---|---|
| ![Dashboard overview](docs/screenshots/dashboard.png) | ![Privacy events](docs/screenshots/privacy.png) | ![File access tracing](docs/screenshots/files.png) |
| ![Blocked connections](docs/screenshots/blocked.png) | ![Battery & power](docs/screenshots/battery.png) | |

*(Screenshots were taken on a demo machine — `demo-mac`, user `demo`. Example IPs use the
documentation ranges `203.0.113.x`.)*

---

## What you get

- **🎥 Privacy watch** — every camera, microphone, contacts, calendar and automation access
  request, with the exact app that made it. You see the honest TCC labels: *request*,
  *granted*, or *denied*.
- **🌐 Live connections** — every TCP/UDP endpoint on the machine: which app, which remote
  server, which country, how much data, live. Every row has a **block** button.
- **📁 File access** — which process opened which file in the folders you care about
  (on-demand on macOS, so it costs nothing until you ask for it).
- **⛔ Blocking that actually works** — block an IP, an IP+port, an app, an entire country,
  or your own blocklist file. Rules land in the OS firewall (pf / iptables / netsh).
  A global **pause blocking** button lifts every enforced rule at once (and resume
  re-applies them) for the moments a block cuts your own connectivity.
- **🌐 Name-layer blocking** — the DNS shield answers NXDOMAIN for blocked **domains**
  (ads/trackers die at the name, so no IP snapshots, no shared-CDN collateral). The
  🌐 button on any live connection feeds its host straight into the shield's custom
  blocklist.
- **🔋 The rest of the vitals** — battery, RAM, disk, top CPU processes, USB devices, logins,
  and (if you plug one in) an Android phone's camera/mic/network usage.
- **⚡ Energy & battery usage** — *which apps drain the battery, and when*: a battery drain
  chart, a ranked per-app energy table with each app's estimated share of the measured
  drain, and a weekday × hour heatmap of when usage ran high. Sampled every minute and
  kept for the retention window — see [Energy & battery usage](#energy--battery-usage).
- **🦅 wHawk companion** — the host watchdog (RATs, MITM, beacons, persistence, exfiltration)
  now lives in its own app; its alerts' ⛔ button still lands the firewall block here, through
  this app's own block pipeline.
- **📡 wGrid companion** — the known-IP intel feed (provider network ranges) is its own app
  too; the Blocked panel's country rules fetch their CIDR data from it automatically.

Everything runs **locally**: one small Go binary + a web dashboard on `127.0.0.1`. No account,
no cloud, no telemetry.

---

## Install

### The easy way — with the AppDeck launcher

1. Put this folder in the launcher's `Apps/` directory (or import its zip).
2. Start the launcher — it builds the app automatically on first start.
3. Click the **🛡️ AppScope Monitor** tile. Your browser opens the dashboard. Done.

### The standalone way — just Go

Requires [Go](https://go.dev/dl/) 1.27+. No C compiler, no extra installs — the whole thing
is pure Go.

```sh
cd AppScopeMonitor
go build -o monitor ./cmd/monitor   # builds the binary
./monitor --open                     # start it and open the dashboard
```

The dashboard lives at `http://127.0.0.1:8765` (change with `--port`).

---

## Your first five minutes

1. **Look at the top row.** Four cards: camera/mic status, active connections, live download
   and upload speed, and total events this hour. Below them, the traffic chart and the live
   connections table.
2. **Find a talker.** In *Live connections*, sort or filter by app. Every row shows where the
   connection goes (IP, host, country) and how long it's been alive.
3. **Block something.** Click the 🚫/**⛔** button on any row (or use the form on the
   *Blocked connections* panel — try `203.0.113.10`, a safe test address). The rule appears
   instantly with status **queued**.
4. **Make it real — the one-time Grant.** Queued rules are stored but not enforced, because
   changing the firewall needs permission the monitor doesn't have. Click **grant** on the
   Blocked panel; your OS asks for your password **once** (UAC on Windows, polkit on Linux,
   password sheet on macOS) and every queued rule goes live. The monitor itself never runs
   with elevated rights — see [Safety](#safety--the-one-time-grant) if you want the details.
5. **Make it yours.** Pick a theme (Auto / Dark / Blue / Light / Red — Auto follows your
   system's light/dark preference), drag panels around, resize them, hide the ones you
   don't care about. Your layout is remembered.

---

## Everything it can do

| Area | Features |
|---|---|
| **Watch** | Live connection table (app, PID, user, protocol, host, geo, per-connection block, per-domain DNS block) · per-app and per-site traffic · traffic **scope lens** (internet / LAN / loopback, loopback rows named after the listening process, dashed local series on the chart) · connections by country/city · data-transfer totals per period · connection history (persisted, filterable) · "new this week" badges on freshly seen destinations |
| **Site visits** | Reconstructed *visits*: one app's sockets to one site, merged back together when the network gap is small (2–30 min, your choice) — each with start time, the moment the network closed (or "still open"), wall-clock span, active transfer time, and exact in/out bytes summed from that visit's own connection counters. Naming uses the DNS shield's answer map when its query log is on, then reverse DNS |
| **Privacy** | Camera / mic / contacts / calendar / automation (AppleScript) events on macOS (TCC) and Windows (ConsentStore) · per-app file-open tracing · on-demand root file tracing with a padlock toggle |
| **Block** | Rule types: `ip`, `ip:port`, app (path), country (all its IPv4 ranges), blocklist file, pasted IP list, wGrid-managed provider lists · one-click re-apply · per-country ⛔ from the geo table · global pause/resume for every enforced rule |
| **DNS shield** | A built-in filtering resolver (`dnsfilter.go`): answers NXDOMAIN for blocked **domains** — ads/trackers die at the name layer, so no IP snapshots, no shared-CDN collateral. HOSTS-format lists (MVPS, StevenBlack) paste in as-is; `allow-*` lists carve exceptions; the 🌐 button on live connections appends to the custom list; upstreams auto-discover per platform (`/etc/resolv.conf`, Windows TCP/IP registry; `dns_upstreams` config overrides). Loopback port 53 is bridged in by the helper's fixed `dns on|off` verb (pf rdr on macOS, iptables REDIRECT on Linux) |
| **Vitals** | Battery + power estimates, RAM, disks/volumes, top CPU processes, USB/device connect events, login sessions, focused app |
| **Energy** | Per-app energy & battery **history**: drain chart with steep-drain spans flagged, ranked apps with their share of the measured drain, weekday × hour usage heatmap — honest about *how* each number was measured (see below) |
| **Companions** | The host watchdog (**wHawk**) and the known-IP intel feed (**wGrid**) are separate launcher apps; wTower forwards nothing and fetches only the CIDR tables its country rules need from wGrid
| **Dashboard** | Live updates over SSE · 5 themes (Auto follows the OS light/dark choice; the active palette is injected server-side, so no flash on load) · drag / resize / hide / lock any panel · persisted layout · activity-by-hour heatmap (who calls home at 3am) · configurable retention with automatic purging · history purge tools |
| **Data** | Everything stored in a local SQLite file (`data/`) — inspect or delete it any time; the 🗑 button purges old events |

---

## Energy & battery usage

The *Energy & battery usage* panel (System tab) answers "which app is eating my
battery, and when does it run hot". It is fed by the `energy` collector: every
minute it samples the battery gauge and every process's energy, and appends one
`energy_samples` row plus per-app `energy_buckets` (one bucket per hour). Nothing
leaves the machine.

- **Drain chart** — battery charge across the window; spans that drained
  ≥ 10 %/h are shaded and labelled with their rate.
- **Apps** — ranked by accumulated energy, with each app's share and its
  estimated **battery %** consumed. The estimate is the *measured* battery drop
  over the window's discharging spans, split by each app's share of the energy
  the apps used in that window. Charging/AC spans contribute nothing, and on a
  desktop Mac without a battery the battery column reads `n/a`.
- **Heatmap** — weekday × hour, one cell per local hour; hover a cell for the
  app that used the most energy in it.

### How the numbers are measured (the capability ladder)

macOS has no public per-app battery API. The collector picks the best source it
is *allowed* to use, and the badge on the panel names it — it never labels an
estimate as a measurement:

| Run as | macOS | Linux | Windows |
|---|---|---|---|
| normal user | **energy impact** — `top`'s per-process POWER column, the same relative score Activity Monitor's Energy tab shows | battery watts from `/sys` + per-process CPU share | per-process CPU share |
| elevated | **powermetrics** — the OS's own per-process energy accounting, plus a one-time back-fill of the battery timeline from `pmset -g log` | + **RAPL** package energy counters (measured watts) | CPU share (Windows has no per-process power API), plus a one-time `powercfg /batteryreport` back-fill |

Elevation is detected at runtime (`wtower.IsElevated`) and the collector never
elevates itself — how the app gets started elevated is the launcher's call, the
same contract the firewall's direct/helper mode switch already follows. On
Windows and Linux that is the AppDeck card's 🔓 **Elevated** toggle; on macOS
that toggle grants TCC/Full Disk Access but not root, so the powermetrics leg
only runs under a deck (or manual `sudo`) that actually is root.

Caveats worth knowing: energy impact is *relative* (this app vs. the others right
now), not milliwatts; the battery-share estimate inherits that; and the history
starts empty and fills in as wTower runs (elevated runs back-fill it once).
Samples ride the normal retention window; the hour buckets keep the same
extended horizon as the usage report, so the 7-day heatmap survives a short
event window.

---

## The DNS shield (ad blocking done right)

The Blocked panel stops traffic by IP — the right tool for countries,
scam infrastructure and known-bad netblocks. Ads don't fit that layer:
they share CDN IPs with legitimate sites, and an IP snapshot goes stale
the moment an ad network re-hosts. The DNS shield blocks one layer up,
at the **name**: a query for a blocked domain is answered `NXDOMAIN`
before it ever leaves the machine.

1. **Start it** — the *DNS shield* panel's start button (or set
   `"dns_shield": true` in the config to autostart). It listens on
   `127.0.0.1:5333` (UDP+TCP), unprivileged.
2. **Feed it** — paste a list into the panel (the MVPS HOSTS file works
   verbatim) or drop `*.txt` files into `data/dnsblocklists/`. Files
   named `allow-*.txt` are allowlists and win over every blocklist;
   localhost and your own `.local` names are always safe. Lists
   hot-reload when the files change.
   **📝 log queries** (opt-in) additionally remembers asked names and the
   IPs upstream resolved them to — memory only, never written to disk,
   wiped when switched off. It is what names the Site visits panel with
   the exact domain instead of reverse-DNS guesses.
3. **Route it** — click *route system DNS*: the helper gains one fixed
   verb (`appscope-block dns on|off`) that redirects loopback port 53
   into the shield — a hardcoded constant, nothing user-supplied (re-run
   Grant once if the installed helper predates it). Then set the system
   DNS to `127.0.0.1` once (System Settings → your network service → DNS
   servers; on Linux, your resolv.conf manager).
   **macOS**: a pf `rdr` pair via the block helper. **Linux**: the same
   helper adds an iptables `nat OUTPUT REDIRECT` pair. **Windows**: there
   is no UDP port redirect — instead set `"dns_port": 53` in the config
   and run the monitor elevated, so the shield binds port 53 itself.

What to expect: queries, blocked count and per-list sizes show live in
the panel. Upstream resolvers are discovered from the platform —
`/etc/resolv.conf` on macOS/Linux, the per-interface TCP/IP registry
values on Windows — and refresh on network changes (loopback entries are
ignored — that's the shield itself once you switch); pin them with
`"dns_upstreams": "1.1.1.1, 9.9.9.9"`. DNS cannot touch ads that ride
the same domain as content (YouTube) — keep a browser extension for
those. Turn the shield off with the same toggle; `dns off` removes the
redirect and flushes the resolver cache. Linux note: distros running
systemd-resolved manage resolv.conf themselves — point its global DNS at
`127.0.0.1` with `resolvectl` or your network manager.

---

## How it's built (for the curious / the expert)

```
┌────────────────────────────── collectors (per platform) ──────────────────────────────┐
│  privacy (TCC/ConsentStore)   files (fs_usage/auditd/FSW)   network (lsof/ss/netsh)  │
│  battery · devices · logins · appfocus · android (adb)          build-tag selected    │
└──────────────┬─────────────────────────────────────────────────┬──────────────────────┘
               │ events                                          │ snapshots
               ▼                                                 ▼
        ┌────────────┐   ┌──────────┐   ┌──────────────────────────────┐
        │  store.go  │◄──│ context  │──►│ netstate (conns, traffic)    │
        │ SQLite+SSE │   │  Ctx     │   └──────────────────────────────┘
        └─────┬──────┘   └────┬─────┘
              │ events         │
              ▼                ▼
        ┌────────────────────────────┐      ┌─────────────────────────────────────┐
        │ server.go — HTTP + SSE on  │      │ enforcer — pf / iptables / netsh    │
        │ 127.0.0.1, embedded web UI │      │ + one-shot privileged grant helpers │
        └────────────────────────────┘      └─────────────────────────────────────┘
```

- **One Go module, three dependencies**: `modernc.org/sqlite` (pure-Go SQLite, no cgo),
  `golang.org/x/sys`, and `golang.org/x/net/route` (reads the macOS neighbor table in-process —
  exec'd `arp -a` comes back empty whenever its parent is an ad-hoc signed binary, which
  every Go build is). Cross-compiles everywhere.
- **Platform matrix** — the three platform collectors are native on Windows, macOS and Linux:

  | OS | amd64 | arm64 | 386 | armv7 | notes |
  |---|:---:|:---:|:---:|:---:|---|
  | Windows (primary) | ✔ | ✔ | ✔ | – | enforcer via netsh + `AppScopeBlock` broker task |
  | Linux | ✔ | ✔ | ✔ | ✔ | iptables direct (root) or via sudo helper |
  | macOS | ✔ | ✔ | – | – | pf anchor + app firewall via helper |
  | FreeBSD/OpenBSD/NetBSD | ✔ | – | – | – | portable collectors only; blocking queues |

- **Repo layout**: `*.go` at root (context, config, store, server, netstate, geo, enforcer,
  grant, themes, report) · `collectors/` (build-tagged per OS) · `web/` (dashboard, embedded
  in the binary) · `cmd/wtower/` (CLI entrypoint) · `scripts/` (grant/revoke helpers,
  embedded and materialized at start) · `data/` (shipped lists: DNS blocklists, FireHOL IP
  snapshot) · `docs/screenshots/`.
- **CLI flags**: `--config` · `--host` · `--port` · `--open` · `--debug`.
- **Country blocking** uses per-country CIDR ranges (IPv4), fetched from the wGrid app's
  `/api/networks` surface and cached in `data/country-cidrs/`. When the feed is unreachable
  the source relocates (launcher registry lookup on the `wgrid` app id, then a
  signature-validated loopback port scan), and country rules without data simply stay queued.
  Ad-domain blocking rides the DNS shield; the FireHOL level1 IP snapshot ships in
  `data/blocklists/`.
- **External network calls (all optional, cached)**: wGrid's provider sources (Google,
  Cloudflare, GitHub, FireHOL git clone — they live in the wGrid app now), geo enrichment via
  ip-api.com and a one-shot own-country lookup for the guardrail below. wTower's own
  collectors make zero external requests beyond those lookups.

### Safety — the one-time grant

The monitor never runs elevated. When you click **grant**, a *drop-only* helper is installed
through your OS's own password dialog, and it can do exactly one thing: add or remove BLOCK
rules.

- Arguments are strictly validated (IPv4 parse, port range, absolute paths) — in the monitor
  *and again inside the helper*.
- Loopback, RFC1918, CGNAT, link-local and multicast ranges are filtered before anything
  reaches the firewall, so the dashboard and your LAN can never be caught by a block. Blocking
  your own country requires an explicit extra confirmation.
- The grant API is loopback-only — a phone on your Wi-Fi can't trigger password dialogs.
- Click the padlock on the Blocked panel to revoke: helper, its passwordless entry, and all
  applied rules are removed; stored rules return to queued.

---

## The companion apps (wHawk, wGrid)

The host watchdog and the IP intel feed were merged into wTower for a while and are
standalone launcher apps again:

- **wHawk** (host watchdog) watches the machine itself — processes, network listeners,
  ARP/DNS state, persistence locations, the firewall — and alerts on compromise indicators.
  Its alerts' block button lands the firewall rule through wTower's own enforcement pipeline
  (`POST /api/wtower/block`): same validation, guardrails and Grant flow as a rule typed
  into the Blocked panel. Its state migrated out of this app's `data/watchdog/` folder on
  its first run (alerts, rules, exclusions, baseline — never overwritten).
- **wGrid** (known-IP intel feed) fetches the published network ranges of well-known
  providers and serves the `/api/networks` surface the country-block source here has always
  auto-discovered (launcher registry, then a signature-validated loopback port scan). Its
  state (cache, sources, git repos) migrated from `data/watchdog/` the same way.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| LAN panel shows almost nothing | Click **Scan** — discovery probes the subnet actively, so idle devices appear as they answer (MAC-less `(probe)` rows first, hardware address once ARP knows it). **Scan** rebuilds the list from scratch: a device it doesn't see at that moment (a phone asleep) is dropped until it answers again — custom names are kept and follow the device back. To diagnose from a terminal: `go run ./cmd/landiag` in the app folder prints every stage (sweep, ARP, RIB, probes) with a verdict. |
| LAN devices all named `—` | Names come from the network's DNS: wTower reverse-looks-up each address, which only yields something when the router registers its DHCP clients' hostnames. A router that doesn't (an ISP ZTE ONT, with **Local Network → DNS → Domain Name** empty and no **Host Name** entries) answers "no such host" for every device. The fix is in the router's DNS settings — or rename devices in the panel: custom names are remembered across scans and restarts until the row is forgotten. |
| LAN devices all show MAC `unknown` (macOS) | macOS withholds the neighbor table until an *app* is allowed **Local Network** access, and it can only ask an app — never a plain binary. So wTower copies itself into a tiny helper app (`<data dir>/lan-helper/wTower.app`, with the app's icon) and has macOS run that. The first **Scan** brings up the Allow prompt for **wTower** (asked once; also under System Settings → Privacy & Security → Local Network) and the list refills by itself. Until then devices are still listed by IP from active probing. |
| Panel says `fs_usage exits immediately` | Another tracer holds the kernel stream: `sudo pkill -9 -x fs_usage`, then click the chip again. |
| Rules stuck on `queued` | Expected until you grant once. Click **grant** on the Blocked panel. |
| `port already in use` | Another instance is running, or pass `--port <other>`. |
| File panel empty on Linux | Full per-syscall attribution needs root + auditd; the no-root `/proc` mode only sees files held open between polls. |

## Building & testing

```sh
gofmt -l .          # should print nothing
go vet ./...
go test ./...
go build ./...      # host platform
./build.sh          # full cross-platform matrix into dist/
```

---

*Categories of data this app touches: process list, network endpoints, TCC/privacy logs, file
open events in watched folders. All of it stays in `data/` on your machine.*
