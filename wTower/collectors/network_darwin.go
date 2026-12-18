//go:build darwin

// macOS network collector.
//
//   - `lsof -i -F` -> per-connection table for user-owned processes
//   - `nettop -L`  -> system-wide sockets (including root/system daemons like
//     nsurlsessiond/softwareupdated), per-socket bytes, and per-process rates
//   - `netstat -ibn` -> per-interface totals (rates)
//
// Emits a `connection` event when a (process, remote endpoint) pair is first
// seen.
//
// Mirrors collectors/network_macos.py.
package collectors

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"wtower"
)

// NetworkMacOS collects connections (lsof + nettop for system daemons) +
// per-process traffic (nettop).
type NetworkMacOS struct {
	*BaseCollector
	seen           map[seenKeyDarwin]bool
	prevBytes      map[string][2]int64
	prevIface      map[string][2]int64
	prevLocalIface map[string][2]int64 // lo* counters, the local chart series
	pidMeta        map[int]pidInfo
	byteTicks      int
	byteWarmup     int // run the first two samples immediately (t=0s, t=3s) so scoped rates appear right away
}

type pidInfo struct {
	user string
	app  string
}

type seenKeyDarwin struct {
	pid   string
	proto string
	lp    int
	rip   string
	rp    int
}

type darwinConn struct {
	pid        any
	app        any
	user       any
	proto      string
	state      string
	localIP    string
	localPort  any
	remoteIP   string
	remotePort any
}

// NewNetworkMacOS creates the collector.
func NewNetworkMacOS(ctx *wtower.Ctx) *NetworkMacOS {
	b := NewBase(ctx, "network-macos", "Connections (lsof) + per-process traffic (nettop)",
		"network")
	c := &NetworkMacOS{BaseCollector: b, seen: map[seenKeyDarwin]bool{},
		prevBytes: map[string][2]int64{}, prevIface: map[string][2]int64{},
		pidMeta: map[int]pidInfo{}}
	b.setRun(c.run)
	return c
}

// newNetworkCollector is the registry hook for the "network" category on darwin.
func newNetworkCollector(ctx *wtower.Ctx) wtower.Collector {
	return NewNetworkMacOS(ctx)
}

// Available: always available on darwin.
func (c *NetworkMacOS) Available() (bool, string) { return true, "" }

func (c *NetworkMacOS) run() {
	interval := c.Ctx.Poll("network", 3.0)
	c.SetStatus("active", "")
	for !c.Stopped() {
		t0 := wtower.Now()
		func() {
			defer func() {
				if r := recover(); r != nil {
					c.SetStatus("degraded", panicString(r))
				}
			}()
			nt := sampleNettop()
			if len(nt.connBytes) > 0 {
				c.Ctx.Net.UpdateConnBytes(nt.connBytes)
			}
			conns := c.mergeConns(c.lsofConns(), nt.conns)
			c.Ctx.Net.UpdateConnections(c.connRows(conns))
			c.emitNewConns(conns, interval)
			rates, ifaces, tin, tout, lin, lout := c.traffic(t0, nt.appBytes)
			c.Ctx.Net.UpdateTraffic(rates, ifaces, tin, tout, lin, lout)
			// per-app scoped totals refresh on a slower cadence (~15s), except
			// for the first two polls so scoped app rates populate within ~3s
			c.byteTicks++
			if c.byteWarmup < 2 || c.byteTicks >= 5 {
				if c.byteWarmup < 2 {
					c.byteWarmup++
				}
				c.byteTicks = 0
				if len(nt.appBytes) > 0 {
					c.Ctx.Net.UpdateAppBytes(nt.appBytes)
				}
			}
		}()
		c.Sleep(interval)
	}
}

func (c *NetworkMacOS) connRows(conns []darwinConn) []map[string]any {
	rows := make([]map[string]any, 0, len(conns))
	for _, conn := range conns {
		rows = append(rows, map[string]any{
			"pid": conn.pid, "app": conn.app, "user": conn.user,
			"proto": conn.proto, "state": conn.state,
			"local_ip": conn.localIP, "local_port": conn.localPort,
			"remote_ip": conn.remoteIP, "remote_port": conn.remotePort,
		})
	}
	return rows
}

// -- connections ----------------------------------------------------------

// lsofConns parses `lsof -F0` output: NUL-terminated fields; each record's
// last field is followed by a newline. Parse as a flat token stream.
func (c *NetworkMacOS) lsofConns() []darwinConn {
	_, out, _ := wtower.Run([]string{"/usr/sbin/lsof", "-a", "-i", "-n", "-P",
		"-w", "-F0pcnuPnT"}, 12*time.Second)
	var conns []darwinConn
	var proc struct {
		pid  any
		app  any
		user any
	}
	var file *lsofFile

	flush := func() {
		if file != nil && (file.proto == "tcp" || file.proto == "udp") &&
			file.localPort != nil {
			state := file.state
			if file.proto == "udp" && state == "" {
				state = "BOUND"
			}
			conns = append(conns, darwinConn{
				pid: proc.pid, app: proc.app, user: proc.user,
				proto: file.proto, state: state,
				localIP: file.localIP, localPort: file.localPort,
				remoteIP: file.remoteIP, remotePort: file.remotePort,
			})
		}
		file = nil
	}

	for _, tok := range strings.Split(out, "\x00") {
		tok = strings.Trim(tok, "\n\r")
		if len(tok) < 2 {
			continue
		}
		tag, val := tok[0], tok[1:]
		switch tag {
		case 'p':
			flush()
			if pid, err := strconv.Atoi(val); err == nil {
				proc.pid = pid
			} else {
				proc.pid = nil
			}
			proc.app, proc.user = nil, nil
		case 'c':
			proc.app = val
		case 'u':
			if uid, err := strconv.Atoi(val); err == nil {
				proc.user = wtower.UsernameForUID(uid)
			} else {
				proc.user = val
			}
		case 'f':
			flush()
			file = &lsofFile{}
		default:
			if file == nil {
				continue
			}
			switch tag {
			case 'P':
				file.proto = strings.ToLower(val)
			case 'n':
				parseLsofAddr(file, val)
			case 'T':
				if strings.HasPrefix(val, "ST=") {
					file.state = val[3:]
				}
			}
		}
	}
	flush()
	return conns
}

type lsofFile struct {
	proto      string
	state      string
	localIP    string
	localPort  any
	remoteIP   string
	remotePort any
}

func parseLsofAddr(row *lsofFile, val string) {
	local, remote := val, ""
	if idx := strings.Index(val, "->"); idx >= 0 {
		local, remote = val[:idx], val[idx+2:]
	}
	lip, lport := rpartition(local, ":")
	row.localIP = strings.Trim(lip, "[]")
	if row.localIP == "" {
		row.localIP = "*"
	}
	row.localPort = intOrNilSS(lport)
	if remote != "" {
		rip, rport := rpartition(remote, ":")
		row.remoteIP = strings.Trim(rip, "[]")
		if row.remoteIP == "" {
			row.remoteIP = "*"
		}
		row.remotePort = intOrNilSS(rport)
	}
}

func (c *NetworkMacOS) emitNewConns(conns []darwinConn, interval float64) {
	if len(c.seen) > 4096 {
		c.seen = map[seenKeyDarwin]bool{}
	}
	for _, conn := range conns {
		key := seenKeyDarwin{
			pid: pyStr(conn.pid), proto: conn.proto,
			lp:  wtower.IntOr(conn.localPort, 0),
			rip: conn.remoteIP, rp: wtower.IntOr(conn.remotePort, 0),
		}
		if c.seen[key] {
			continue
		}
		c.seen[key] = true
		c.Emit(&wtower.Event{
			Category: "network",
			Kind:     "connection",
			App:      conn.app,
			Pid:      conn.pid,
			User:     conn.user,
			Remote:   connEventAddr(conn.remoteIP, conn.remotePort),
			Local:    pyJoinAddr(conn.localIP, conn.localPort),
			Proto:    conn.proto,
			Detail:   fmt.Sprintf("%s (new in last %.0fs)", pyStr(conn.state), interval),
		})
	}
}

// -- traffic --------------------------------------------------------------

func (c *NetworkMacOS) traffic(t0 float64, perApp map[string][2]int64) (map[string]wtower.Rate, map[string]wtower.Rate, float64, float64, float64, float64) {
	rates := map[string]wtower.Rate{}
	if perApp == nil {
		perApp = map[string][2]int64{}
	}

	first := len(c.prevBytes) == 0
	dt := 0.0
	if !first {
		dt = wtower.Now() - t0
		if dt < 0.1 {
			dt = 0.1
		}
	}
	for app, v := range perApp {
		tin, tout := v[0], v[1]
		if prev, ok := c.prevBytes[app]; ok && dt > 0 {
			rates[app] = wtower.Rate{
				In:       float64(maxI64(tin-prev[0], 0)) / dt,
				Out:      float64(maxI64(tout-prev[1], 0)) / dt,
				TotalIn:  tin,
				TotalOut: tout,
			}
		} else {
			rates[app] = wtower.Rate{TotalIn: tin, TotalOut: tout}
		}
	}
	c.prevBytes = map[string][2]int64{}
	for app, r := range rates {
		c.prevBytes[app] = [2]int64{r.TotalIn, r.TotalOut}
	}

	ifaces, tin, tout, lin, lout := c.ifaceRates(dt)
	return rates, ifaces, tin, tout, lin, lout
}

func (c *NetworkMacOS) ifaceRates(dt float64) (map[string]wtower.Rate, float64, float64, float64, float64) {
	_, out, _ := wtower.Run([]string{"/usr/sbin/netstat", "-ibn"}, 8*time.Second)
	totals := map[string][2]int64{}
	localTotals := map[string][2]int64{} // lo* interfaces, charted separately
	headerIdx := -1
	var iName, iIn, iOut int
	for _, line := range strings.Split(out, "\n") {
		toks := strings.Fields(line)
		if headerIdx < 0 {
			hasIn, hasOut := false, false
			for i, t := range toks {
				if t == "Name" {
					iName = i
				}
				if t == "Ibytes" {
					iIn, hasIn = i, true
				}
				if t == "Obytes" {
					iOut, hasOut = i, true
				}
			}
			if hasIn && hasOut {
				headerIdx = 1
			}
			continue
		}
		if len(toks) <= maxInt(iName, maxInt(iIn, iOut)) {
			continue
		}
		name := toks[iName]
		ib, err1 := strconv.ParseInt(toks[iIn], 10, 64)
		ob, err2 := strconv.ParseInt(toks[iOut], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if strings.HasPrefix(name, "lo") {
			localTotals[name] = [2]int64{ib, ob}
			continue
		}
		if strings.HasPrefix(name, "bridge") {
			continue // VM bridges: neither internet nor loopback
		}
		totals[name] = [2]int64{ib, ob}
	}
	var tin, tout int64
	for _, v := range totals {
		tin += v[0]
		tout += v[1]
	}
	prev := c.prevIface
	rate := map[string]wtower.Rate{}
	var localInRate, localOutRate float64
	if len(prev) > 0 {
		for name, v := range totals {
			ib, ob := v[0], v[1]
			pib, pob := ib, ob
			if p, ok := prev[name]; ok {
				pib, pob = p[0], p[1]
			}
			d := dt
			if d < 0.1 {
				d = 0.1
			}
			rate[name] = wtower.Rate{
				In:       float64(maxI64(ib-pib, 0)) / d,
				Out:      float64(maxI64(ob-pob, 0)) / d,
				TotalIn:  ib,
				TotalOut: ob,
			}
		}
	}
	// loopback rates: the local-traffic chart series (kept out of the
	// interface rate map, whose totals feed the internet-facing counters)
	localPrev := c.prevLocalIface
	if len(localPrev) > 0 {
		d := dt
		if d < 0.1 {
			d = 0.1
		}
		for name, v := range localTotals {
			p, ok := localPrev[name]
			if !ok {
				continue
			}
			localInRate += float64(maxI64(v[0]-p[0], 0)) / d
			localOutRate += float64(maxI64(v[1]-p[1], 0)) / d
		}
	}
	c.prevIface = totals
	c.prevLocalIface = localTotals
	var tinRate, toutRate float64
	for _, r := range rate {
		tinRate += r.In
		toutRate += r.Out
	}
	return rate, tinRate, toutRate, localInRate, localOutRate
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// -- nettop (system-wide sockets + per-process/per-socket bytes) -----------

type nettopSample struct {
	conns     []darwinConn
	connBytes map[string][2]int64
	appBytes  map[string][2]int64
}

// sampleNettop runs `nettop -n -x -L 1` (CSV mode, numeric addresses) once
// and extracts per-process totals, per-socket byte counters, and sockets
// (including root/system daemons like nsurlsessiond and softwareupdated that
// unprivileged lsof cannot see).
func sampleNettop() nettopSample {
	_, out, _ := wtower.Run([]string{"/usr/bin/nettop", "-n", "-x", "-L", "1"},
		10*time.Second)
	return parseNettopCSV(out)
}

func parseNettopCSV(out string) nettopSample {
	sample := nettopSample{
		connBytes: map[string][2]int64{},
		appBytes:  map[string][2]int64{},
	}
	var curApp string
	var curPID any
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "time,") {
			continue
		}
		cols := strings.SplitN(line, ",", 7)
		if len(cols) < 6 {
			continue
		}
		col1 := cols[1]
		if isNettopSocketField(col1) {
			if curPID == nil {
				continue
			}
			sp := strings.IndexByte(col1, ' ')
			if sp <= 0 {
				continue
			}
			protoRaw := strings.ToLower(col1[:sp])
			endpoints := col1[sp+1:]
			sep := strings.Index(endpoints, "<->")
			if sep < 0 {
				continue
			}
			localRaw, remoteRaw := endpoints[:sep], endpoints[sep+3:]
			ipv6 := strings.HasSuffix(protoRaw, "6")
			proto := protoRaw[:3]

			localIP, localPort := parseNettopEndpoint(localRaw, ipv6)
			remoteIP, remotePort := parseNettopEndpoint(remoteRaw, ipv6)
			if remotePort == nil && remoteIP == "*" {
				remoteIP = ""
			}
			state := strings.TrimSpace(cols[3])
			if proto == "udp" && state == "" {
				state = "BOUND"
			}
			if localPort != nil {
				sample.conns = append(sample.conns, darwinConn{
					pid: curPID, app: curApp,
					proto: proto, state: state,
					localIP: localIP, localPort: localPort,
					remoteIP: remoteIP, remotePort: remotePort,
				})
			}

			localKey := nettopSockEndpoint(localRaw, ipv6)
			remoteKey := nettopSockEndpoint(remoteRaw, ipv6)
			if localKey != "" && remoteKey != "" && cols[4] != "" && cols[5] != "" {
				bin, err1 := strconv.ParseInt(cols[4], 10, 64)
				bout, err2 := strconv.ParseInt(cols[5], 10, 64)
				if err1 == nil && err2 == nil {
					sample.connBytes[wtower.ConnBytesKey(protoRaw, localKey, remoteKey)] = [2]int64{bin, bout}
				}
			}
			continue
		}

		dot := strings.LastIndexByte(col1, '.')
		if dot <= 0 {
			curApp, curPID = "", nil
			continue
		}
		pid, err := strconv.Atoi(col1[dot+1:])
		if err != nil {
			curApp, curPID = "", nil
			continue
		}
		curApp = col1[:dot]
		curPID = pid
		if cols[4] != "" && cols[5] != "" {
			bin, err1 := strconv.ParseInt(cols[4], 10, 64)
			bout, err2 := strconv.ParseInt(cols[5], 10, 64)
			if err1 == nil && err2 == nil {
				prev := sample.appBytes[curApp]
				sample.appBytes[curApp] = [2]int64{prev[0] + bin, prev[1] + bout}
			}
		}
	}
	return sample
}

func isNettopSocketField(s string) bool {
	return strings.HasPrefix(s, "tcp4 ") ||
		strings.HasPrefix(s, "tcp6 ") ||
		strings.HasPrefix(s, "udp4 ") ||
		strings.HasPrefix(s, "udp6 ")
}

func parseNettopEndpoint(addr string, ipv6 bool) (string, any) {
	if addr == "" || addr == "*:*" || addr == "*.*" {
		return "*", nil
	}
	sep := ":"
	if ipv6 {
		sep = "."
	}
	idx := strings.LastIndex(addr, sep)
	if idx < 0 {
		return addr, nil
	}
	ip := addr[:idx]
	if ip == "" {
		ip = "*"
	}
	return ip, intOrNilSS(addr[idx+1:])
}

// mergeConns combines lsof's user-owned sockets (which carry full process names
// and usernames) with nettop sockets for system/root PIDs that lsof cannot see.
func (c *NetworkMacOS) mergeConns(lsofConns, nettopConns []darwinConn) []darwinConn {
	lsofPIDs := make(map[int]bool, len(lsofConns))
	for _, conn := range lsofConns {
		if pid, ok := conn.pid.(int); ok {
			lsofPIDs[pid] = true
		}
	}
	var missingPIDs []int
	seenMissing := map[int]bool{}
	var extra []darwinConn
	for _, conn := range nettopConns {
		pid, ok := conn.pid.(int)
		if !ok || lsofPIDs[pid] {
			continue
		}
		extra = append(extra, conn)
		if _, cached := c.pidMeta[pid]; !cached && !seenMissing[pid] {
			seenMissing[pid] = true
			missingPIDs = append(missingPIDs, pid)
		}
	}
	if len(missingPIDs) > 0 {
		c.lookupPIDMeta(missingPIDs)
	}
	merged := make([]darwinConn, 0, len(lsofConns)+len(extra))
	merged = append(merged, lsofConns...)
	for _, conn := range extra {
		if pid, ok := conn.pid.(int); ok {
			if meta, found := c.pidMeta[pid]; found {
				if meta.user != "" {
					conn.user = meta.user
				}
				if meta.app != "" {
					conn.app = meta.app
				}
			}
		}
		merged = append(merged, conn)
	}
	return merged
}

func (c *NetworkMacOS) lookupPIDMeta(pids []int) {
	if len(c.pidMeta) > 2048 {
		c.pidMeta = map[int]pidInfo{}
	}
	parts := make([]string, len(pids))
	for i, p := range pids {
		parts[i] = strconv.Itoa(p)
		c.pidMeta[p] = pidInfo{} // negative-cache exited/kernel PIDs
	}
	_, out, _ := wtower.Run([]string{"ps", "-p", strings.Join(parts, ","),
		"-o", "pid=,user=,comm="}, 5*time.Second)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp1 := strings.IndexAny(line, " \t")
		if sp1 <= 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sp1])
		if err != nil {
			continue
		}
		rest := strings.TrimSpace(line[sp1+1:])
		sp2 := strings.IndexAny(rest, " \t")
		if sp2 <= 0 {
			continue
		}
		user := rest[:sp2]
		comm := strings.TrimSpace(rest[sp2+1:])
		app := ""
		if comm != "" {
			app = filepath.Base(comm)
		}
		c.pidMeta[pid] = pidInfo{user: user, app: app}
	}
}

// nettopSockEndpoint normalises a nettop socket endpoint to "ip:port".
// IPv6 endpoints use "addr.port" (dot) notation; wildcard endpoints ("*.*")
// don't identify a connection and yield "".
func nettopSockEndpoint(addr string, ipv6 bool) string {
	if addr == "" || strings.HasPrefix(addr, "*") {
		return ""
	}
	if ipv6 {
		idx := strings.LastIndex(addr, ".")
		if idx < 0 {
			return addr
		}
		return addr[:idx] + ":" + addr[idx+1:]
	}
	return addr
}
