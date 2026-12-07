// Temporary (TTL) rules: request-body parsing for expires_at/source/reason/
// alert_id and the background reaper that lifts expired blocks and DNS
// rules, so false positives never permanently break an app.
package wtower

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// maxRuleTTL caps the accepted TTL (a fat-fingered "5000h" must not turn a
// "temporary" block into a permanent one). expires_at is held to the same
// horizon — capping two of the three spellings would leave the third open.
const (
	maxRuleTTLDays = 30
	maxRuleTTL     = maxRuleTTLDays * 24 * time.Hour
)

// resolveRuleMeta extracts the optional temporary-rule fields from a JSON
// body (the /api/blocks and /api/dns add shapes). The TTL may arrive as
// expires_at (absolute epoch seconds, wins), ttl_seconds, or ttl ("5m",
// "1h", "24h" — time.ParseDuration). Absent fields leave the meta zero
// (permanent, source "manual" — set by the store on insert).
func resolveRuleMeta(body map[string]any) (RuleMeta, error) {
	meta := RuleMeta{
		Source:  strings.TrimSpace(StrOf(body["source"])),
		Reason:  strings.TrimSpace(StrOf(body["reason"])),
		AlertID: strings.TrimSpace(StrOf(body["alert_id"])),
	}
	if meta.Source == "" {
		meta.Source = "manual"
	}
	if len(meta.Source) > 32 {
		return meta, fmt.Errorf("source is too long (max 32)")
	}
	if len(meta.Reason) > 200 {
		return meta, fmt.Errorf("reason is too long (max 200)")
	}
	if len(meta.AlertID) > 64 {
		return meta, fmt.Errorf("alert_id is too long (max 64)")
	}
	if v, ok := ToFloat(body["expires_at"]); ok && v != 0 {
		// a deadline that already passed would be applied and swept in the
		// same breath — refuse it like any other impossible TTL
		if v <= Now() {
			return meta, fmt.Errorf("expires_at is in the past")
		}
		if v > Now()+maxRuleTTL.Seconds() {
			return meta, fmt.Errorf("expires_at is capped at %d days ahead", maxRuleTTLDays)
		}
		meta.ExpiresAt = v
		return meta, nil
	}
	if v, ok := ToFloat(body["ttl_seconds"]); ok && v != 0 {
		return withTTLSecs(meta, v)
	}
	if s := strings.TrimSpace(StrOf(body["ttl"])); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return meta, fmt.Errorf("ttl must be like 5m, 1h or 24h (%v)", err)
		}
		return withTTLSecs(meta, d.Seconds())
	}
	return meta, nil
}

func withTTLSecs(meta RuleMeta, secs float64) (RuleMeta, error) {
	if secs <= 0 {
		return meta, fmt.Errorf("ttl must be positive")
	}
	if secs > maxRuleTTL.Seconds() {
		return meta, fmt.Errorf("ttl is capped at %d days", maxRuleTTLDays)
	}
	meta.ExpiresAt = Now() + secs
	return meta, nil
}

// importedRuleMeta re-validates a rule document's TTL/provenance fields
// through the same gate as the REST add path — an import file is data, never
// trusted — and normalizes an absent source to "manual".
func importedRuleMeta(expiresAt float64, source string, reason, alertID *string) (RuleMeta, error) {
	body := map[string]any{"source": source}
	if expiresAt != 0 {
		body["expires_at"] = expiresAt
	}
	if reason != nil {
		body["reason"] = *reason
	}
	if alertID != nil {
		body["alert_id"] = *alertID
	}
	return resolveRuleMeta(body)
}

// blockExpired reports whether a temporary firewall rule's TTL has lapsed.
func blockExpired(b *Block, now float64) bool {
	return b.ExpiresAt > 0 && b.ExpiresAt <= now
}

// dnsRuleExpired is blockExpired's counterpart for DNS-shield rules.
func dnsRuleExpired(r *DNSRule, now float64) bool {
	return r.ExpiresAt > 0 && r.ExpiresAt <= now
}

// enforcementKey names the slot a firewall rule occupies in the helper's
// state. The helper keeps a set keyed by target, not one entry per row: two
// stored rules with the same key share a single pf line / netsh rule /
// iptables spec and cannot be lifted separately.
func enforcementKey(b *Block) string {
	v := b.Value
	if b.Type == "app" && b.AppPath != nil && *b.AppPath != "" {
		v = *b.AppPath
	}
	return b.Action + "|" + b.Type + "|" + v
}

// maybeEnforced reports whether a stored rule can be in the firewall right
// now. "error" counts as maybe on purpose — an apply can land half-way
// before failing (iptables inserts OUTPUT, then INPUT fails) — and
// un-enforcing a rule that is not there is a no-op.
func maybeEnforced(status *string) bool {
	if status == nil {
		return true
	}
	switch *status {
	case "queued", "paused", "unsupported":
		return false
	}
	return true
}

// Reaper lifts expired temporary rules: un-enforces the firewall rule and
// deletes the row (blocks), or deletes the DNS rule and reloads the shield.
// Deleted outright — a lapsed "temporary" rule should vanish, and Reconcile
// never re-applies a row that no longer exists (nor a lapsed one — it skips
// expired rows).
type Reaper struct {
	Ctx *Ctx

	// unapply releases a rule's enforcement in the firewall; tests swap in
	// a stub so the real helper never runs.
	unapply func(*Block) (string, string)

	mu       sync.Mutex
	started  bool
	stopCh   chan struct{}
	stopOnce sync.Once
	done     chan struct{}
}

// NewReaper creates the reaper (call Sweep once at startup, then Start).
func NewReaper(ctx *Ctx) *Reaper {
	rp := &Reaper{
		Ctx:    ctx,
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	rp.unapply = func(r *Block) (string, string) {
		if ctx == nil || ctx.Enforcer == nil {
			return "removed", "no enforcer"
		}
		return ctx.Enforcer.Unapply(r)
	}
	return rp
}

// Sweep removes every expired block and DNS rule; returns the count lifted.
// One pass is idempotent and safe to run at startup and on every tick.
func (rp *Reaper) Sweep() int {
	if rp == nil || rp.Ctx == nil || rp.Ctx.Store == nil {
		return 0
	}
	now := Now()
	lifted := 0
	expired, err := rp.Ctx.Store.ListExpiredBlocks(now)
	if err != nil {
		fmt.Printf("[blocks] expiry sweep: %v\n", err)
	}
	if len(expired) > 0 {
		// the rules that stay, to tell a target somebody else still covers.
		// Without that picture lifting is unsafe (it could take a live rule
		// with it), so a failed read waits for the next tick.
		live, err := rp.liveTargets(now)
		if err != nil {
			fmt.Printf("[blocks] expiry sweep: %v\n", err)
		} else {
			for _, r := range expired {
				if rp.liftBlock(r, live) {
					lifted++
				}
			}
		}
	}
	expiredDNS, err := rp.Ctx.Store.ListExpiredDNSRules(now)
	if err != nil {
		fmt.Printf("[dns] expiry sweep: %v\n", err)
	}
	removedDNS := false
	for _, r := range expiredDNS {
		if rp.Ctx.DNSShield != nil {
			if err := rp.Ctx.DNSShield.RemoveRule(r.ID); err != nil {
				fmt.Printf("[dns] expired rule #%d: remove: %v\n", r.ID, err)
				continue
			}
		} else if err := rp.Ctx.Store.RemoveDNSRule(r.ID); err != nil {
			fmt.Printf("[dns] expired rule #%d: remove: %v\n", r.ID, err)
			continue
		}
		removedDNS = true
		lifted++
		fmt.Printf("[dns] lifted expired rule #%d (%s %s)\n", r.ID, r.Type, r.Value)
	}
	if removedDNS && rp.Ctx.DNSShield != nil {
		rp.Ctx.DNSShield.Reload()
	}
	return lifted
}

// liveTargets is the enforcement-key set of every rule that has not lapsed.
func (rp *Reaper) liveTargets(now float64) (map[string]bool, error) {
	rules, err := rp.Ctx.Store.ListBlocks()
	if err != nil {
		return nil, err
	}
	live := make(map[string]bool, len(rules))
	for _, r := range rules {
		if !blockExpired(r, now) {
			live[enforcementKey(r)] = true
		}
	}
	return live, nil
}

// liftBlock releases one expired firewall rule and drops its row. The
// enforcement goes first and the row only once that worked: deleting the row
// of a rule still in pf would orphan it (no record, no lift button). A target
// another live rule still covers is left in place — the helper keys its state
// by target, so un-enforcing would take the survivor's line with it.
func (rp *Reaper) liftBlock(r *Block, live map[string]bool) bool {
	if !live[enforcementKey(r)] && maybeEnforced(r.Status) {
		if status, detail := rp.unapply(r); status == "error" {
			if detail == "" {
				detail = "unknown error"
			}
			fmt.Printf("[blocks] expired #%d (%s): cannot lift: %s\n",
				r.ID, r.Value, detail)
			rp.Ctx.Store.UpdateBlockStatus(r.ID, "error",
				"TTL lapsed — could not lift the block from the firewall "+
					"("+truncate(detail, 160)+"); retrying")
			return false
		}
	}
	if err := rp.Ctx.Store.RemoveBlock(r.ID); err != nil {
		fmt.Printf("[blocks] expired #%d: remove: %v\n", r.ID, err)
		return false
	}
	fmt.Printf("[blocks] lifted expired rule #%d (%s %s)\n", r.ID, r.Type, r.Value)
	return true
}

// Start launches the periodic sweep loop (default 30s cadence — short TTLs
// like 5m still land well inside their window).
func (rp *Reaper) Start(interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	rp.mu.Lock()
	if rp.started {
		rp.mu.Unlock()
		return
	}
	rp.started = true
	rp.mu.Unlock()
	go rp.loop(interval)
}

func (rp *Reaper) loop(interval time.Duration) {
	defer close(rp.done)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-rp.stopCh:
			return
		case <-t.C:
			rp.Sweep()
		}
	}
}

// Stop signals the loop to finish (waits if it was started).
func (rp *Reaper) Stop() {
	rp.stopOnce.Do(func() { close(rp.stopCh) })
	rp.mu.Lock()
	started := rp.started
	rp.mu.Unlock()
	if started {
		<-rp.done
	}
}
