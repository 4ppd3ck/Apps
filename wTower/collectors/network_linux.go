//go:build linux

// Linux network collector.
//
//   - `ss -tunapep` -> per-connection table (pid, process, uid, local/remote)
//   - /proc/net/dev -> per-interface byte rates
//   - `nethogs`     -> optional per-process traffic rates (if installed)
//
// Emits a `connection` event when a (process, remote endpoint) pair is first
// seen.
//
// Mirrors collectors/network_linux.py.
package collectors

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wtower"
)

var (
	reUsers = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	reUIDSS = regexp.MustCompile(`uid=(\d+)`)
)

// NetworkLinux collects connections (ss) + per-interface rates.
type NetworkLinux struct {
	*BaseCollector
	seen           map[seenKey]bool
	prevIface      map[string][2]int64
	prevLocalIface map[string][2]int64 // lo* counters, the local chart series
	nethogsRd      *bufio.Reader
}

type seenKey struct {
	pid   string
	proto string
	lp    int
	rip   string
	rp    int
}

// NewNetworkLinux creates the collector.
func NewNetworkLinux(ctx *wtower.Ctx) *NetworkLinux {
	b := NewBase(ctx, "network-linux",
		"Connections (ss) + per-interface rates, optional nethogs", "network")
	c := &NetworkLinux{BaseCollector: b, seen: map[seenKey]bool{},
		prevIface: map[string][2]int64{}}
	b.setRun(c.run)
	return c
}

// newNetworkCollector is the registry hook for the "network" category on Linux.
func newNetworkCollector(ctx *wtower.Ctx) wtower.Collector {
	return NewNetworkLinux(ctx)
}

// Available checks for iproute2's ss.
func (c *NetworkLinux) Available() (bool, string) {
	if rc, _, _ := wtower.Run([]string{"ss", "-V"}, 5*time.Second); rc != 0 {
		return false, "ss not found (iproute2 required)"
	}
	return true, ""
}

func (c *NetworkLinux) run() {
	interval := c.Ctx.Poll("network", 3.0)
	c.SetStatus("active", "")
	c.startNethogs()
	for !c.Stopped() {
		t0 := wtower.Now()
		func() {
			defer func() {
				if r := recover(); r != nil {
					c.SetStatus("degraded", panicString(r))
				}
			}()
			conns := c.ssConns()
			c.Ctx.Net.UpdateConnections(conns)
			c.emitNew(conns)
			c.traffic(t0)
		}()
		c.Sleep(interval)
	}
}

// -- connections -----------------------------------------------------------

func (c *NetworkLinux) ssConns() []map[string]any {
	_, out, _ := wtower.Run([]string{"ss", "-tunapep"}, 10*time.Second)
	var conns []map[string]any
	lines := strings.Split(out, "\n")
	for _, line := range lines[1:] {
		toks := strings.Fields(line)
		if len(toks) < 6 {
			continue
		}
		proto, state := toks[0], toks[1]
		local, peer := toks[4], toks[5]
		row := map[string]any{
			"proto": proto, "state": state, "app": nil, "pid": nil,
			"user": nil, "local_ip": nil, "local_port": nil,
			"remote_ip": nil, "remote_port": nil,
		}
		lip, lport := rpartition(local, ":")
		row["local_ip"] = strings.Trim(lip, "[]")
		row["local_port"] = intOrNilSS(lport)
		if peer != "" && !strings.HasPrefix(peer, "*") &&
			!strings.HasPrefix(peer, "0.0.0.0") && !strings.HasPrefix(peer, "[::]") {
			rip, rport := rpartition(peer, ":")
			row["remote_ip"] = strings.Trim(rip, "[]")
			row["remote_port"] = intOrNilSS(rport)
		}
		if mu := reUsers.FindStringSubmatch(line); mu != nil {
			row["app"] = mu[1]
			if pid, err := strconv.Atoi(mu[2]); err == nil {
				row["pid"] = pid
			}
		}
		if mu := reUIDSS.FindStringSubmatch(line); mu != nil {
			if uid, err := strconv.Atoi(mu[1]); err == nil {
				row["user"] = wtower.UsernameForUID(uid)
			}
		} else if pid, ok := row["pid"].(int); ok {
			// unprivileged ss omits uid=; own processes are stat-able
			if st, err := os.Stat("/proc/" + strconv.Itoa(pid)); err == nil {
				if sys, sysOk := st.Sys().(*syscall.Stat_t); sysOk {
					row["user"] = wtower.UsernameForUID(int(sys.Uid))
				}
			}
		}
		if row["local_port"] != nil {
			conns = append(conns, row)
		}
	}
	return conns
}

func (c *NetworkLinux) emitNew(conns []map[string]any) {
	if len(c.seen) > 4096 {
		c.seen = map[seenKey]bool{}
	}
	for _, conn := range conns {
		key := seenKey{
			pid: pyStr(conn["pid"]), proto: pyStr(conn["proto"]),
			lp:  wtower.IntOr(conn["local_port"], 0),
			rip: pyStr(conn["remote_ip"]), rp: wtower.IntOr(conn["remote_port"], 0),
		}
		if c.seen[key] {
			continue
		}
		c.seen[key] = true
		c.Emit(&wtower.Event{
			Category: "network",
			Kind:     "connection",
			App:      conn["app"],
			Pid:      conn["pid"],
			User:     conn["user"],
			Remote:   connEventAddr(conn["remote_ip"], conn["remote_port"]),
			Local:    pyJoinAddr(conn["local_ip"], conn["local_port"]),
			Proto:    conn["proto"],
			Detail:   conn["state"],
		})
	}
}

// -- traffic ---------------------------------------------------------------

func (c *NetworkLinux) traffic(t0 float64) {
	dt := wtower.Now() - t0
	if dt < 0.1 {
		dt = 0.1
	}
	ifaces, tin, tout, lin, lout := c.ifaceBytes(dt)
	appRates := c.nethogsRates()
	c.Ctx.Net.UpdateTraffic(appRates, ifaces, tin, tout, lin, lout)
}

func (c *NetworkLinux) ifaceBytes(dt float64) (map[string]wtower.Rate, float64, float64, float64, float64) {
	totals := map[string][2]int64{}
	localTotals := map[string][2]int64{} // lo* interfaces, charted separately
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]wtower.Rate{}, 0.0, 0.0, 0.0, 0.0
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 2 {
		lines = lines[2:]
	}
	for _, line := range lines {
		name, rest, found := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !found || strings.TrimSpace(rest) == "" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		ib, _ := strconv.ParseInt(f[0], 10, 64)
		ob, _ := strconv.ParseInt(f[8], 10, 64)
		if strings.HasPrefix(name, "lo") {
			localTotals[name] = [2]int64{ib, ob}
			continue
		}
		totals[name] = [2]int64{ib, ob}
	}
	var tin, tout int64
	for _, v := range totals {
		tin += v[0]
		tout += v[1]
	}
	prev := c.prevIface
	c.prevIface = totals
	localPrev := c.prevLocalIface
	c.prevLocalIface = localTotals
	rate := map[string]wtower.Rate{}
	var tinRate, toutRate, localInRate, localOutRate float64
	for name, v := range totals {
		ib, ob := v[0], v[1]
		pib, pob := ib, ob // Python: prev.get(name, (ib, ob))
		if p, ok := prev[name]; ok {
			pib, pob = p[0], p[1]
		}
		r := wtower.Rate{
			In:       float64(maxI64(ib-pib, 0)) / dt,
			Out:      float64(maxI64(ob-pob, 0)) / dt,
			TotalIn:  ib,
			TotalOut: ob,
		}
		rate[name] = r
		tinRate += r.In
		toutRate += r.Out
	}
	// loopback rates: the local-traffic chart series (kept out of the
	// interface rate map, whose totals feed the internet-facing counters)
	for name, v := range localTotals {
		p, ok := localPrev[name]
		if !ok {
			continue
		}
		localInRate += float64(maxI64(v[0]-p[0], 0)) / dt
		localOutRate += float64(maxI64(v[1]-p[1], 0)) / dt
	}
	return rate, tinRate, toutRate, localInRate, localOutRate
}

// -- per-process rates via nethogs (optional) -------------------------------

func (c *NetworkLinux) startNethogs() {
	if wtower.Which("nethogs") == "" {
		c.SetStatus("active", "ss + /proc/net/dev (install nethogs for "+
			"per-process traffic rates)")
		return
	}
	proc, reader, err := wtower.PopenStream([]string{"nethogs", "-t", "-v", "2"})
	if err != nil {
		return
	}
	c.registerProc(proc)
	c.nethogsRd = reader
}

func (c *NetworkLinux) nethogsRates() map[string]wtower.Rate {
	if c.nethogsRd == nil {
		return map[string]wtower.Rate{}
	}
	rates := map[string]wtower.Rate{}
	deadline := wtower.Now() + 0.05
	for wtower.Now() < deadline {
		line, err := c.nethogsRd.ReadString('\n')
		if line == "" || (err != nil && strings.TrimSpace(line) == "") {
			break
		}
		parts := strings.Split(strings.Trim(line, "\r\n"), "\t")
		if len(parts) != 3 || parts[0] == "Refreshing:" || parts[0] == "" {
			continue
		}
		sent, err1 := strconv.ParseFloat(parts[1], 64)
		recv, err2 := strconv.ParseFloat(parts[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		app := strings.Split(strings.Split(parts[0], "/")[0], "?")[0]
		if app == "" {
			app = "unknown"
		}
		r := rates[app]
		r.In += recv * 1024
		r.Out += sent * 1024
		rates[app] = r
	}
	return rates
}
