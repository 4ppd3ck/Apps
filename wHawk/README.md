# 🚨 wHawk

**A host-compromise watchdog for your machine — RATs, MITM, rogue IPs, zombie processes,
keyloggers, exfiltration: checked every 15 seconds, alerted the moment they appear.**

wHawk never talks to the internet. It watches *your own machine* — processes, network
listeners, ARP/DNS state, persistence locations, the firewall — and enriches network
findings with provider intelligence from **wGrid** (its loopback-only partner) and
connection data from **wTower** when that's running. Detection rules, not vibes:
every alert names the check, the evidence, and what to do.

| | | |
|---|---|---|
| ![Alerts](docs/screenshots/alerts.png) | ![Firewall & Policy](docs/screenshots/checks.png) | ![Settings](docs/screenshots/settings.png) |
| ![Resources](docs/screenshots/resources.png) | ![Ports](docs/screenshots/ports.png) | |

*(Screenshots: a real catch — the watchdog flagged a binary running from a temp directory,
exactly the way malware stages itself.)*

---

## What you get

- **🧟 Process checks** — zombies, orphans, known attack-tool names, execution from temp
  paths.
- ** RAT/backdoor listeners, rogue remotes, beacon-callback patterns** — enriched with
  wTower's connection stream when available.
- **🕵️ MITM checks** — gateway MAC changes, ARP conflicts/spoofing, DNS resolver changes,
  rebinding probes.
- **⚓ Persistence checks** — new launch agents/daemons, cron, autostart, systemd units,
  Run keys, startup folders.
- **🧱 Firewall checks** — firewall state, default policies, per-app allow rules.
- **🔌 Local ports** — searchable TCP listeners and bound UDP ports, owning process
  when visible, likely service, bind scope and risk guidance. Network-bound
  databases, admin/remote-access services, development servers and unattributed
  owners are highlighted; loopback-only ports do not create port alerts. The
  table also includes per-app active connection endpoints from wTower when it is
  running, with public/private/loopback address classification.
- **⚡ CPU & memory** — the **Resources** tab shows which processes are eating CPU
  and resident memory, sampled with every scan, with alert thresholds you set there:
  a process sustaining more than a CPU percent or a memory amount (your choice)
  alerts at Medium, two scans in a row, so one hot sample never fires.
- **👁 Watched paths** — name folders or files (Settings tab, `watch_paths`) and any
  application touching one alerts at High, online or not. A file still open at scan time is
  caught by the local scan; a file opened and closed between scans needs wTower's file
  watcher (see [Settings](#settings) for how that is enabled on each system).
- **🔔 Notifications** — pop-ups from wHawk's own process, inside the launcher or
  standalone, on macOS, Linux, the BSDs and Windows: an on/off switch, a sound switch,
  and a tick box per severity — any combination, webhooks included (Settings tab).
- **🚨 A working alert pipeline** — severities CRITICAL→INFO, ack/exclude/auto-ack per
  finding, silencing windows, notifications, export; scans every 15 s. The alert list
  sorts by newest, oldest, severity or repeat count and filters by time window
  (15 min → 7 days) — and remembers your filter choices across restarts.
- **⛔ The wTower bridge** — alerts that name a public remote IP carry a **⛔ block**
  button: one click queues a firewall block for that IP in the running wTower
  (over loopback; the rule lands behind wTower's own validation and Grant flow).
  wHawk finds it, you approve it, wTower cuts it.
- **🔒 Architecture honesty** — wHawk makes **zero external requests**; the *only*
  internet-facing half of the pair is wGrid (see its README), and they talk over
  loopback.

---

## Install

### The easy way — with the AppDeck launcher

1. Put this folder in the launcher's `Apps/` directory (or import its zip).
2. Start the launcher — it builds wHawk on first start — and click the **🚨 wHawk**
   tile. Run it beside **wTower** and **wGrid** for the full picture; the peers are
   found automatically through the launcher's app registry.

### Build it yourself

Requires [Go](https://go.dev/dl/):

```sh
go build -o whawk ./cmd/whawk
./whawk                         # or: ./whawk -once   (one scan, print, exit)
./build.sh --all                # every supported OS/arch, into dist/
```

---

## Your first five minutes

1. Open the dashboard — severity counts up top; unacked findings below with
   evidence JSON.
2. Read an alert fully: check name, the plain-language explanation, the evidence payload.
3. Real alert → investigate; known-benign → **ack** once, **exclude** the rule, or
   **auto-ack** its future occurrences.
4. Scan the **CHECKS** list — each shows what it looks for and how long it took.
5. Open **Settings**: press **Send a test notification** to see pop-ups work on your
   system, and **Export alerts** to keep an incident record.
6. Open **Ports** to review TCP listeners and UDP endpoints. Filter by protocol,
   bind scope, risk, connection state, app, or remote endpoint; choose a
   table heading to sort ascending, then click it again to reverse the order.
   **Scan now** requests a normal wHawk scan.

The port inventory is collected locally and offline; it does not depend on wTower
or wGrid. “Network interface” and “All interfaces” describe the socket's bind
address only and do not guarantee reachability through the OS firewall, router,
or other network controls. A flagged service is a prompt to verify its purpose,
authentication, and network exposure—not proof of compromise.

### Port-scan platform notes

- **Linux:** reads `/proc/net` socket tables and maps socket inodes to process
  file descriptors. Systems using `hidepid` or other `/proc` restrictions may
  show ports without process names or mark a scan partial.
- **macOS:** uses the built-in `lsof` command for TCP listeners and UDP sockets. Full command names are
requested (instead of lsof's default shortened display), and process
enumeration is a fallback. It can only attribute processes visible to the
wHawk user; permissions and socket-table access affect coverage.
- **Windows:** uses PowerShell's `Get-NetTCPConnection` and `Get-NetUDPEndpoint`
  cmdlets and process enumeration. If PowerShell or either networking cmdlet is
  unavailable or denied, wHawk marks the scan incomplete instead of presenting
  an empty inventory as complete.

The scan inventories TCP listeners and bound UDP endpoints, not established
outbound connections. The optional active-connection rows and their app names
come from wTower's local connection feed; UDP sockets may also include a remote
endpoint when the operating system reports one. No process-killing or firewall
changes are offered from the Ports view.

---

## Settings

The **Settings** tab holds notifications, the export and the watched paths. Every
box there saves the moment you change it.

### Notifications

Pop-ups are sent by wHawk's own process, so they work the same inside the
launcher and standalone, on every system wHawk runs on.

- **Pop-up notifications** — on or off.
- **Sound** — the pop-up's sound; on or off.
- **Tell me about** — a tick box per severity: Critical, High, Medium, Low, Info.
  Any combination goes, gaps and none included; webhooks follow the same choice
  (`notify.severities` in `rules.user.json`; a file written before it existed keeps
  its `notify.min_severity`). Changing the posture moves the set only until you
  have picked one yourself.
- **Send a test notification** — one pop-up by the same road the alerts take,
  reporting what happened, including a tool that refused and why.

One pop-up goes out when an alert is first seen, and again every half hour while
it is still there and not acknowledged.

| System | Pop-up | Sound |
|---|---|---|
| macOS | `terminal-notifier` when installed, else Notification Center (shown as from Script Editor) | yes |
| Linux | `notify-send`, else `zenity`, `kdialog` or `xmessage` | where a sound player exists |
| FreeBSD, OpenBSD, NetBSD | the Linux tools | no separate sound |
| Windows | a toast, else a tray balloon | with the toast |

A tool that refuses hands over to the next one. When nothing appears, it is
usually the system rather than wHawk: a Focus / Do Not Disturb mode mutes every
pop-up until it ends (they wait in the notification list), and the notifier needs
the system's own permission — on macOS, `terminal-notifier` or Script Editor
under System Settings → Notifications.

### Export alerts

Every recorded alert with its evidence, as one JSON file. Opened in a browser it
downloads. Inside the launcher, wHawk writes it itself to `exports/` in its data
folder and offers **Show in Finder** (the folder, on other systems) — the
launcher needs no access to your Downloads folder for it.

### Watched folders & files

One path per line (`watch_paths`). Every application touching one of them alerts
at High, online or not; indexers and backup services never alert. A path matches
however it is spelled — `\` or `/`, any letter case, `~` for the home folder —
and `/`, a whole drive and the home folder are refused, since every process would
trip them.

| System | A file still open at scan time | Opened and closed between scans | The alert names the program |
|---|---|---|---|
| macOS | wHawk's own scan | wTower's file watcher (Grant on its Files chip; add the folder to its watched list) | yes |
| Linux | wHawk's own scan (other users' processes need root) | wTower run with sudo and auditd | yes |
| Windows | not available | wTower's file watcher only | only with wTower run as Administrator and `openfiles /local on` on; otherwise the alert says the program is unidentified |

The last two columns need the folder to be in wTower's own watched list as well;
outside it, only wHawk's own scan applies.

---

## How it's built (for the curious / the expert)

```
cmd/whawk/
├─ engine.go / beacon.go / exfil.go / integ.go — the detection engine: process, network,
│   beacon-periodicity, exfil-heuristics and integrity checks
├─ resources.go — per-process CPU/memory sampling (Resources tab) and its threshold alerts
├─ firewall.go / intel.go / peers.go — firewall state; provider intelligence via loopback
│   wGrid; launcher-registry peer discovery + one-time state migration
├─ ports.go — local TCP/UDP inventory, per-OS discovery and port-risk guidance
├─ alert.go / exclusions.go — severity pipeline, the pop-ups of each system, ack/exclude/auto-ack persistence
└─ main.go — loopback server + UI
Scripts/tcc.sh — macOS TCC helper
```

- **No-agent-hub design**: the watchdog reads only local state (+ the loopback feeds);
  there is no code path to an external network destination.
- `-once` mode makes the whole engine scriptable (cron it, pipe to your alerting).

## Verify

```sh
go build ./... && go vet ./... && go test ./...
./whawk -once
```
