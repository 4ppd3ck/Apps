// Shared, thread-safe state of current network activity, served to the
// dashboard (mirrors monitor/netstate.py).
package wtower

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// DirectionOf is the heuristic connection direction; documented as best-effort.
// Mirrors Python: int() conversion failure -> "outbound".
func DirectionOf(localPort, remotePort any) string {
	lp, lpOK := ToInt(localPort)
	rp, rpOK := ToInt(remotePort)
	if !lpOK || !rpOK {
		return "outbound"
	}
	if (rp != 0 && rp < 1024) || ServiceName(rp) != "" {
		return "outbound"
	}
	if (lp != 0 && lp < 1024) || ServiceName(lp) != "" {
		return "inbound"
	}
	if lp >= 49152 && rp >= 49152 {
		return "outbound"
	}
	return "outbound"
}

// Rate is a traffic rate entry: {"in", "out", "total_in", "total_out"}.
type Rate struct {
	In       float64 `json:"in"`
	Out      float64 `json:"out"`
	TotalIn  int64   `json:"total_in"`
	TotalOut int64   `json:"total_out"`
}

// HistoryPoint is one traffic-history sample: {"ts", "in", "out"} plus the
// loopback rates ("local_in"/"local_out") when the platform reports them.
type HistoryPoint struct {
	Ts       float64 `json:"ts"`
	In       float64 `json:"in"`
	Out      float64 `json:"out"`
	LocalIn  float64 `json:"local_in,omitempty"`
	LocalOut float64 `json:"local_out,omitempty"`
}

// TrafficSample is one cumulative interface-counter observation.
type TrafficSample struct {
	Ts      float64
	RxBytes int64
	TxBytes int64
}

// NetState holds the latest connection table + per-app traffic rates +
// interface totals history.
type NetState struct {
	mu              sync.Mutex
	connections     []map[string]any
	appRates        map[string]Rate
	ifaces          map[string]Rate
	history         []HistoryPoint
	historyLen      int
	updatedAt       float64
	store           *Store
	sessionStart    float64
	connBytes       map[string][2]int64        // best-effort per-connection counters
	scopedRates     map[string]map[string]Rate // scope -> app -> Rate from per-socket deltas
	lastConnBytesAt float64

	// per-destination byte accounting: connBytes are cumulative per socket
	// and vanish when the socket closes, so each counter sample is diffed
	// against the previous one and the deltas accumulate per (app, scope,
	// remote) until they flush to the store's destination_traffic table.
	// The remote key is the plain IP except for loopback, where it is the
	// full "ip:port" endpoint — on loopback every row is 127.0.0.1, and the
	// port (which local service answered) is the only interesting part.
	destPending   map[string][2]int64 // keyed "app\x00scope\x00remote"
	lastDestFlush float64

	// per-app process-level byte accounting (nettop per-process totals,
	// TCP+UDP): same diff-and-accumulate pattern, flushed into app_traffic.
	// QUIC/UDP traffic has no observable remote endpoint, so this is the
	// only source that captures it.
	appPending   map[string][2]int64
	lastAppBytes map[string][2]int64

	// report rollup: the same flush feeds the per-day usage_daily buckets.
	// usageNamer turns a remote IP into its registrable domain at flush
	// time (cache-only lookups — see WireReportRollup); nil = IP literals.
	usageNamer func(ip string) string
}

// NewNetState creates the shared network state.
func NewNetState(historyLen int) *NetState {
	return &NetState{
		appRates:     map[string]Rate{},
		ifaces:       map[string]Rate{},
		historyLen:   historyLen,
		sessionStart: Now(),
	}
}

// SetStore attaches persistent traffic history storage.
func (n *NetState) SetStore(store *Store) {
	n.mu.Lock()
	n.store = store
	n.mu.Unlock()
}

// connStateAliases maps every platform's spelling of a connection state to
// the netstat-style long name the dashboard filters on. Keyed by the
// upper-cased input with "-" and "_" stripped, so Linux `ss` ("ESTAB",
// "FIN-WAIT-1"), Windows PowerShell ("SYNSENT", "TIMEWAIT") and macOS lsof
// ("SYN_RCVD") all collapse onto one form. Without this, the dashboard's
// state filter matches only Windows rows and Linux connections never show.
var connStateAliases = map[string]string{
	"ESTABLISHED": "ESTABLISHED",
	"ESTAB":       "ESTABLISHED",
	"SYNSENT":     "SYN_SENT",
	"SYNRCVD":     "SYN_RECV",
	"SYNRECV":     "SYN_RECV",
	"SYNRECEIVED": "SYN_RECV",
	"FINWAIT1":    "FIN_WAIT_1",
	"FINWAIT2":    "FIN_WAIT_2",
	"CLOSEWAIT":   "CLOSE_WAIT",
	"CLOSING":     "CLOSING",
	"LASTACK":     "LAST_ACK",
	"TIMEWAIT":    "TIME_WAIT",
	"LISTEN":      "LISTEN",
	"UNCONN":      "UNCONN",
	"CLOSED":      "CLOSED",
	"BOUND":       "BOUND",
}

// NormalizeConnState canonicalises a collector-reported connection state
// (unknown spellings pass through upper-cased).
func NormalizeConnState(state string) string {
	if state == "" {
		return ""
	}
	compact := strings.NewReplacer("-", "", "_", "").Replace(strings.ToUpper(state))
	if canon, ok := connStateAliases[compact]; ok {
		return canon
	}
	return strings.ToUpper(state)
}

// UpdateConnections replaces the connection table. Rows are normalised in
// place (collectors hand over freshly built per-poll maps), so the snapshot
// and the connection events emitted afterwards share one state spelling.
// Sockets the OS already reports as CLOSED are dropped here: a dead socket
// is not a live connection, and keeping it out lets the store's
// missed-snapshot logic end its history lifecycle instead of resetting the
// counter every poll.
func (n *NetState) UpdateConnections(conns []map[string]any) {
	live := conns[:0]
	for _, conn := range conns {
		if state, ok := conn["state"].(string); ok {
			conn["state"] = NormalizeConnState(state)
		}
		if StrOf(conn["state"]) == "CLOSED" {
			continue
		}
		live = append(live, conn)
	}
	conns = live
	n.mu.Lock()
	n.connections = conns
	ts := Now()
	n.updatedAt = ts
	store := n.store
	// attach the latest per-socket byte counters to the rows BEFORE they
	// reach connection history: each lifecycle then accumulates its own
	// socket's cumulative counters, which is what makes per-visit byte
	// sums exact (the shared per-(app, IP) totals cannot be split across
	// visits). A socket whose counters have not arrived yet keeps whatever
	// the previous poll recorded.
	for _, conn := range conns {
		if counters, ok := n.connBytes[ConnBytesKey(
			StrOf(conn["proto"]),
			formatConnectionEndpoint(conn["local_ip"], conn["local_port"]),
			formatConnectionEndpoint(conn["remote_ip"], conn["remote_port"]),
		)]; ok {
			conn["bytes_in"], conn["bytes_out"] = counters[0], counters[1]
		}
	}
	n.mu.Unlock()
	if store != nil {
		if err := store.RecordConnectionSnapshot(ts, conns); err != nil {
			fmt.Printf("[network] connection history error: %v\n", err)
		}
	}
}

// UpdateTraffic stores per-app/per-interface rates and appends a rate-history
// point; available cumulative interface counters are also persisted. The
// localIn/localOut rates cover loopback interfaces (reported separately so
// the dashboard can chart local traffic without mixing it into the
// internet-facing series).
func (n *NetState) UpdateTraffic(appRates, ifaces map[string]Rate, totalIn, totalOut, localIn, localOut float64) {
	ts := Now()
	var rxBytes, txBytes int64
	hasTotals := false
	for _, rate := range ifaces {
		rxBytes += rate.TotalIn
		txBytes += rate.TotalOut
		hasTotals = true
	}
	n.mu.Lock()
	if appRates != nil {
		n.appRates = appRates
	}
	if ifaces != nil {
		n.ifaces = ifaces
	}
	n.history = append(n.history, HistoryPoint{
		Ts:      ts,
		In:      totalIn,
		Out:     totalOut,
		LocalIn: localIn, LocalOut: localOut,
	})
	if len(n.history) > n.historyLen {
		n.history = n.history[len(n.history)-n.historyLen:]
	}
	store := n.store
	n.mu.Unlock()
	if store != nil && hasTotals {
		if err := store.InsertTrafficSample(ts, rxBytes, txBytes); err != nil {
			fmt.Printf("[network] traffic history error: %v\n", err)
		}
	}
}

// TrafficSummary returns cumulative totals for dashboard-selected periods.
func (n *NetState) TrafficSummary(store *Store) (map[string]any, error) {
	n.mu.Lock()
	ifaces := make(map[string]Rate, len(n.ifaces))
	for name, rate := range n.ifaces {
		ifaces[name] = rate
	}
	sessionStart := n.sessionStart
	n.mu.Unlock()
	var rx, tx int64
	for _, rate := range ifaces {
		rx += rate.TotalIn
		tx += rate.TotalOut
	}
	available := len(ifaces) > 0
	result := map[string]any{
		"available":  available,
		"source":     "network interface counters",
		"since_boot": map[string]any{"available": available, "rx": rx, "tx": tx},
		"session":    map[string]any{"available": false, "rx": int64(0), "tx": int64(0)},
		"hour":       map[string]any{"available": false, "rx": int64(0), "tx": int64(0)},
		"six_hours":  map[string]any{"available": false, "rx": int64(0), "tx": int64(0)},
		"day":        map[string]any{"available": false, "rx": int64(0), "tx": int64(0)},
		"retained":   map[string]any{"available": false, "rx": int64(0), "tx": int64(0)},
	}
	if !available {
		return result, nil
	}
	if store == nil {
		return nil, fmt.Errorf("traffic history store is unavailable")
	}
	now := Now()
	if base, ok, err := store.FirstTrafficSampleAfter(sessionStart); err != nil {
		return nil, err
	} else if ok {
		result["session"] = counterDelta(base, rx, tx, base.Ts)
	}
	for key, duration := range map[string]float64{
		"hour": 3600, "six_hours": 6 * 3600, "day": 24 * 3600,
	} {
		base, ok, err := store.TrafficSampleBefore(now - duration)
		if err != nil {
			return nil, err
		}
		if !ok {
			base, ok, err = store.FirstTrafficSample()
			if err != nil {
				return nil, err
			}
		}
		if ok {
			result[key] = counterDelta(base, rx, tx, base.Ts)
		}
	}
	if base, ok, err := store.FirstTrafficSample(); err != nil {
		return nil, err
	} else if ok {
		result["retained"] = counterDelta(base, rx, tx, base.Ts)
	}
	return result, nil
}

func counterDelta(base TrafficSample, rx, tx int64, since float64) map[string]any {
	deltaRX, deltaTX := rx-base.RxBytes, tx-base.TxBytes
	if deltaRX < 0 {
		deltaRX = 0
	}
	if deltaTX < 0 {
		deltaTX = 0
	}
	return map[string]any{
		"available": true, "rx": deltaRX, "tx": deltaTX, "since": since,
	}
}

// UpdatedAt returns the timestamp of the last connection update.
func (n *NetState) UpdatedAt() float64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.updatedAt
}

// ConnBytesKey builds the per-connection byte-counter key: normalised proto
// ("tcp"/"udp", tcp4/tcp6 collapse to "tcp") plus local and remote
// "ip:port" endpoints. Shared by the macOS nettop collector and the
// snapshot enrichment so both sides agree on one key.
func ConnBytesKey(proto, local, remote string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if len(p) > 1 && (p[len(p)-1] == '4' || p[len(p)-1] == '6') {
		p = p[:len(p)-1] // tcp4/tcp6/udp6 -> tcp/udp
	}
	return p + "|" + local + "|" + remote
}

// destFlushInterval paces destination_traffic writes; a killed daemon loses
// at most this window of byte deltas.
const destFlushInterval = 30.0 // seconds

// SetUsageNamer installs the IP -> registrable-domain resolver used when
// flushing the daily usage rollup. Contract: cache-only (DNS-answer map,
// geo/rDNS caches) — never a blocking lookup; empty return keeps the IP.
func (n *NetState) SetUsageNamer(fn func(ip string) string) {
	n.mu.Lock()
	n.usageNamer = fn
	n.mu.Unlock()
}

// usageDailyDeltas converts flushed byte batches into per-day rollup rows:
// 'app' rows from the per-process totals (the once-counted trend source),
// 'domain' rows from the external, socket-attributed destination deltas
// (loopback/LAN deltas have no domain and must not leak into it), and one
// scoped per-app kind per ClassifyIP scope ('app_external', 'app_lan',
// 'app_loopback') so the report's usage tables can slice by scope. Each
// destination delta is counted exactly once per kind it feeds.
func usageDailyDeltas(day string, namerOf func(string) string,
	appBatch, destBatch []DestinationDelta) []UsageDailyDelta {
	out := make([]UsageDailyDelta, 0,
		len(appBatch)+len(destBatch)*2)
	for _, d := range appBatch {
		if d.App == "" {
			continue
		}
		out = append(out, UsageDailyDelta{
			Day: day, Kind: "app", Key: d.App,
			BytesIn: d.BytesIn, BytesOut: d.BytesOut,
		})
	}
	for _, d := range destBatch {
		if d.App == "" || d.Scope == "" {
			continue
		}
		out = append(out, UsageDailyDelta{
			Day: day, Kind: "app_" + d.Scope, Key: d.App,
			BytesIn: d.BytesIn, BytesOut: d.BytesOut,
		})
		if d.Scope != "external" {
			continue
		}
		key := d.RemoteIP
		if namerOf != nil {
			if dom := namerOf(d.RemoteIP); dom != "" {
				key = dom
			}
		}
		out = append(out, UsageDailyDelta{
			Day: day, Kind: "domain", Key: key,
			BytesIn: d.BytesIn, BytesOut: d.BytesOut,
		})
	}
	return out
}

// flushUsageDaily persists the rollup rows alongside the traffic flush; the
// namer is snapshotted under the store lock at the call site.
func (n *NetState) flushUsageDaily(namerOf func(string) string,
	appBatch, destBatch []DestinationDelta, ts float64) {
	deltas := usageDailyDeltas(LocalDay(ts), namerOf, appBatch, destBatch)
	if len(deltas) == 0 {
		return
	}
	if err := n.store.AddUsageDaily(deltas); err != nil {
		fmt.Printf("[network] usage rollup error: %v\n", err)
	}
	if err := n.store.AddTrafficBuckets(ts, destBatch); err != nil {
		fmt.Printf("[network] traffic bucket error: %v\n", err)
	}
}

// loopbackDestKey names a loopback destination after the service port: a
// loopback socket has one well-known port (the listener) and one ephemeral
// port, and which side carries the service depends on whether the app is
// the client (wtower:8765 for a browser hitting wTower) or the server
// (AppDeck:9090 on its own accept side). The listener table decides;
// fallback is the remote endpoint verbatim. Shared with the destinations
// view so byte-table keys and connection-history spans join.
func loopbackDestKey(remoteIP string, remotePort, localPort any, listeners map[string]string) string {
	ip := strings.Trim(remoteIP, "[]")
	if ip == "" || ip == "*" {
		return ""
	}
	rp := IntOr(remotePort, 0)
	lp := IntOr(localPort, 0)
	if _, known := listeners[strconv.Itoa(rp)]; known && rp > 0 {
		return ip + ":" + strconv.Itoa(rp)
	}
	if _, known := listeners[strconv.Itoa(lp)]; known && lp > 0 {
		return ip + ":" + strconv.Itoa(lp)
	}
	if rp > 0 {
		return ip + ":" + strconv.Itoa(rp)
	}
	return ""
}

// UpdateConnBytes replaces the best-effort per-connection byte counters
// (cumulative since socket creation; macOS nettop per-socket output). A nil
// map clears the previous counters. Counters are diffed against the previous
// sample and the deltas accumulate per (app, remote IP) destination, flushed
// to the store every destFlushInterval so per-site totals survive socket
// churn. Attributing a socket needs the current connection table, so
// unattributable sockets are skipped this round.
func (n *NetState) UpdateConnBytes(counters map[string][2]int64) {
	n.mu.Lock()
	prev := n.connBytes
	n.connBytes = counters
	if counters == nil {
		n.scopedRates = nil
		n.lastConnBytesAt = 0
		n.mu.Unlock()
		return
	}

	appBySock := make(map[string]string, len(n.connections))
	destBySock := make(map[string][2]string, len(n.connections)) // sock -> [scope, destination key]
	// the loopback lens names destinations after the listening service, so
	// collect the ports the live table reports as LISTEN first
	listenerPorts := map[string]string{}
	for _, conn := range n.connections {
		if StrOf(conn["state"]) == "LISTEN" {
			port := StrOf(conn["local_port"])
			if port != "" && port != "0" {
				listenerPorts[port] = StrOf(conn["app"])
			}
		}
	}
	for _, conn := range n.connections {
		key := ConnBytesKey(StrOf(conn["proto"]),
			formatConnectionEndpoint(conn["local_ip"], conn["local_port"]),
			formatConnectionEndpoint(conn["remote_ip"], conn["remote_port"]))
		app, _ := conn["app"].(string)
		if app == "" {
			app = "Unknown"
		}
		appBySock[key] = app
		remoteIP, _ := conn["remote_ip"].(string)
		switch scope := ClassifyIP(remoteIP); scope {
		case "external", "lan":
			destBySock[key] = [2]string{scope, remoteIP}
		case "loopback":
			// name the service: whichever endpoint carries the listening
			// port (see loopbackDestKey) — "wtower:8765", not "127.0.0.1"
			// for the fourth time, and not the browser's ephemeral port
			if dest := loopbackDestKey(remoteIP, conn["remote_port"],
				conn["local_port"], listenerPorts); dest != "" {
				destBySock[key] = [2]string{scope, dest}
			}
		}
	}
	now := Now()
	if n.destPending == nil {
		n.destPending = map[string][2]int64{}
	}
	dt := now - n.lastConnBytesAt
	trackRates := n.lastConnBytesAt > 0 && dt > 0
	scopedBytes := map[string]map[string][2]int64{}
	for key, cur := range counters {
		dIn, dOut := cur[0], cur[1]
		if last, ok := prev[key]; ok {
			// same socket: only the growth is new traffic (a decrease means
			// the counter went away and came back — keep the remainder)
			if cur[0] > last[0] {
				dIn = cur[0] - last[0]
			} else {
				dIn = 0
			}
			if cur[1] > last[1] {
				dOut = cur[1] - last[1]
			} else {
				dOut = 0
			}
		}
		if dIn == 0 && dOut == 0 {
			continue
		}
		app := appBySock[key]
		dest, ok := destBySock[key]
		if app == "" || !ok {
			continue
		}
		scope, remote := dest[0], dest[1]
		if trackRates {
			byApp := scopedBytes[scope]
			if byApp == nil {
				byApp = map[string][2]int64{}
				scopedBytes[scope] = byApp
			}
			curRate := byApp[app]
			curRate[0] += dIn
			curRate[1] += dOut
			byApp[app] = curRate
		}
		dkey := app + "\x00" + scope + "\x00" + remote
		d := n.destPending[dkey]
		d[0] += dIn
		d[1] += dOut
		n.destPending[dkey] = d
	}
	if trackRates {
		rates := make(map[string]map[string]Rate, len(scopedBytes))
		for scope, byApp := range scopedBytes {
			out := make(map[string]Rate, len(byApp))
			for app, v := range byApp {
				out[app] = Rate{In: float64(v[0]) / dt, Out: float64(v[1]) / dt}
			}
			rates[scope] = out
		}
		n.scopedRates = rates
	}
	n.lastConnBytesAt = now
	// one due decision, taken before either flush resets lastDestFlush —
	// computing it again after flushDest set lastDestFlush=now would starve
	// flushApp on every interval
	destDue := n.store != nil && len(n.destPending) > 0 &&
		now-n.lastDestFlush >= destFlushInterval
	flushDest := destDue
	var batch []DestinationDelta
	if flushDest {
		batch = make([]DestinationDelta, 0, len(n.destPending))
		for key, v := range n.destPending {
			app, rest, _ := strings.Cut(key, "\x00")
			scope, remote, _ := strings.Cut(rest, "\x00")
			batch = append(batch, DestinationDelta{
				App: app, Scope: scope, RemoteIP: remote,
				BytesIn: v[0], BytesOut: v[1],
			})
		}
		n.destPending = map[string][2]int64{}
	}
	flushApp := n.store != nil && len(n.appPending) > 0 && destDue
	var appBatch []DestinationDelta
	if flushApp {
		appBatch = make([]DestinationDelta, 0, len(n.appPending))
		for app, v := range n.appPending {
			appBatch = append(appBatch, DestinationDelta{
				App: app, BytesIn: v[0], BytesOut: v[1],
			})
		}
		n.appPending = map[string][2]int64{}
	}
	if flushDest {
		n.lastDestFlush = now
	}
	namer := n.usageNamer
	n.mu.Unlock()

	if flushDest {
		if err := n.store.AddDestinationBytes(batch, now); err != nil {
			fmt.Printf("[network] destination traffic error: %v\n", err)
		}
	}
	if flushApp {
		if err := n.store.AddAppTraffic(appBatch, now); err != nil {
			fmt.Printf("[network] app traffic error: %v\n", err)
		}
	}
	if flushDest || flushApp {
		n.flushUsageDaily(namer, appBatch, batch, now)
	}
}

// UpdateAppBytes replaces the per-process cumulative byte totals (nettop
// per-process aggregates, TCP+UDP). Deltas against the previous sample
// accumulate per app until the shared flush interval elapses. nettop
// sometimes reports a truncated process name, so names are reconciled
// against the live connection table's app names when unambiguous.
func (n *NetState) UpdateAppBytes(appTotals map[string][2]int64) {
	n.mu.Lock()
	prev := n.lastAppBytes
	if n.appPending == nil {
		n.appPending = map[string][2]int64{}
	}
	knownApps := make(map[string]bool, len(n.connections))
	for _, conn := range n.connections {
		if app, ok := conn["app"].(string); ok && app != "" {
			knownApps[app] = true
		}
	}
	for app, cur := range appTotals {
		if app == "" {
			continue
		}
		if !knownApps[app] {
			for known := range knownApps {
				// "Code Helper" is the nettop-truncated tail of "ZCode Helper"
				if strings.HasSuffix(known, " "+app) {
					app = known
					break
				}
			}
		}
		dIn, dOut := cur[0], cur[1]
		if last, ok := prev[app]; ok {
			if cur[0] > last[0] {
				dIn = cur[0] - last[0]
			} else {
				dIn = 0
			}
			if cur[1] > last[1] {
				dOut = cur[1] - last[1]
			} else {
				dOut = 0
			}
		}
		if dIn == 0 && dOut == 0 {
			continue
		}
		d := n.appPending[app]
		d[0] += dIn
		d[1] += dOut
		n.appPending[app] = d
	}
	n.lastAppBytes = appTotals
	n.mu.Unlock()
}

// FlushDestinationBytes persists any pending per-destination and per-app
// byte deltas immediately (used before shutdown and by tests).
func (n *NetState) FlushDestinationBytes() {
	n.mu.Lock()
	if n.store == nil || (len(n.destPending) == 0 && len(n.appPending) == 0) {
		n.mu.Unlock()
		return
	}
	batch := make([]DestinationDelta, 0, len(n.destPending))
	for key, v := range n.destPending {
		app, rest, _ := strings.Cut(key, "\x00")
		scope, remote, _ := strings.Cut(rest, "\x00")
		batch = append(batch, DestinationDelta{
			App: app, Scope: scope, RemoteIP: remote,
			BytesIn: v[0], BytesOut: v[1],
		})
	}
	n.destPending = map[string][2]int64{}
	appBatch := make([]DestinationDelta, 0, len(n.appPending))
	for app, v := range n.appPending {
		appBatch = append(appBatch, DestinationDelta{
			App: app, BytesIn: v[0], BytesOut: v[1],
		})
	}
	n.appPending = map[string][2]int64{}
	ts := Now()
	n.lastDestFlush = ts
	store := n.store
	namer := n.usageNamer
	n.mu.Unlock()
	if len(batch) > 0 {
		if err := store.AddDestinationBytes(batch, ts); err != nil {
			fmt.Printf("[network] destination traffic error: %v\n", err)
		}
	}
	if len(appBatch) > 0 {
		if err := store.AddAppTraffic(appBatch, ts); err != nil {
			fmt.Printf("[network] app traffic error: %v\n", err)
		}
	}
	n.flushUsageDaily(namer, appBatch, batch, ts)
}

// Snapshot returns the enriched view served to the dashboard.
func (n *NetState) Snapshot() map[string]any {
	n.mu.Lock()
	conns := make([]map[string]any, len(n.connections))
	copy(conns, n.connections)
	rates := make(map[string]Rate, len(n.appRates))
	for k, v := range n.appRates {
		rates[k] = v
	}
	ifaces := make(map[string]Rate, len(n.ifaces))
	for k, v := range n.ifaces {
		ifaces[k] = v
	}
	hist := make([]HistoryPoint, len(n.history))
	copy(hist, n.history)
	connBytes := make(map[string][2]int64, len(n.connBytes))
	for k, v := range n.connBytes {
		connBytes[k] = v
	}
	scopedRates := make(map[string]map[string]Rate, len(n.scopedRates))
	for scope, byApp := range n.scopedRates {
		cp := make(map[string]Rate, len(byApp))
		for app, r := range byApp {
			cp[app] = r
		}
		scopedRates[scope] = cp
	}
	updatedAt := n.updatedAt
	n.mu.Unlock()

	appConnections := map[string]int{}
	appConnectionsByScope := map[string]map[string]int{}
	for _, conn := range conns {
		app, ok := conn["app"].(string)
		if !ok || app == "" {
			app = "Unknown"
		}
		appConnections[app]++
		scope := ClassifyIP(StrOf(conn["remote_ip"]))
		byApp := appConnectionsByScope[scope]
		if byApp == nil {
			byApp = map[string]int{}
			appConnectionsByScope[scope] = byApp
		}
		byApp[app]++
	}

	enriched := make([]map[string]any, 0, len(conns))
	seenHosts := map[string]string{}
	for _, c := range conns {
		if len(enriched) >= 600 {
			break
		}
		remoteIP, _ := c["remote_ip"].(string)
		host, seen := seenHosts[remoteIP]
		if !seen {
			host = rdns.Get(remoteIP)
			seenHosts[remoteIP] = host
		}
		row := make(map[string]any, len(c)+4)
		for k, v := range c {
			row[k] = v
		}
		row["scope"] = ClassifyIP(remoteIP)
		row["service"] = ServiceName(IntOr(c["remote_port"], 0))
		if row["service"] == "" {
			row["service"] = ServiceName(IntOr(c["local_port"], 0))
		}
		if host != "" {
			row["host"] = host
		}
		if counters, ok := connBytes[ConnBytesKey(
			StrOf(c["proto"]),
			formatConnectionEndpoint(c["local_ip"], c["local_port"]),
			formatConnectionEndpoint(c["remote_ip"], c["remote_port"]),
		)]; ok {
			row["bytes_in"], row["bytes_out"] = counters[0], counters[1]
		}
		enriched = append(enriched, row)
	}
	return map[string]any{
		"connections":              enriched,
		"app_rates":                rates,
		"app_rates_by_scope":       scopedRates,
		"app_connections":          appConnections,
		"app_connections_by_scope": appConnectionsByScope,
		"ifaces":                   ifaces,
		"history":                  hist,
		"updated_at":               updatedAt,
	}
}
