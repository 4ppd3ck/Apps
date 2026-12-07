// Named, switchable firewall + DNS rule profiles (Home, Public Wi-Fi,
// Lockdown, plus user-saved profiles) for one-click posture changes.
package wtower

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// FirewallProfileSummary is the JSON shape returned by GET /api/profiles.
type FirewallProfileSummary struct {
	Name        string  `json:"name"`
	Label       string  `json:"label"`
	Description string  `json:"description"`
	BlockCount  int     `json:"block_count"`
	DNSCount    int     `json:"dns_count"`
	UpdatedAt   float64 `json:"updated_at"`
	Builtin     bool    `json:"builtin"`
}

var builtinProfiles = []struct {
	name, label, description string
}{
	{"home", "Home", "Trusted home network — baseline rules"},
	{"public-wifi", "Public Wi-Fi", "Untrusted network — stricter ruleset"},
	{"lockdown", "Lockdown", "Maximum restriction — tightest ruleset"},
}

func isBuiltinProfile(name string) bool {
	for _, b := range builtinProfiles {
		if b.name == name {
			return true
		}
	}
	return false
}

func sanitizeProfileSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var out strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			out.WriteRune(r)
			prevDash = false
		} else if !prevDash && out.Len() > 0 {
			out.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(out.String(), "-")
}

// GetMeta reads a key from the store's meta table (empty string if missing).
func (s *Store) GetMeta(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v string
	err := s.db.QueryRow("SELECT v FROM meta WHERE k = ?", k).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// SetMeta upserts a key in the store's meta table.
func (s *Store) SetMeta(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		"INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
		k, v)
	return err
}

// EnsureDefaultProfiles seeds the three built-in profiles if they do not exist
// yet; the first-time "home" profile captures whatever rules are already live.
func EnsureDefaultProfiles(ctx *Ctx) error {
	if ctx == nil || ctx.Store == nil {
		return nil
	}
	now := Now()
	emptyDoc, _ := json.Marshal(RuleExport{Version: 1, ExportedAt: now, Blocks: []*Block{}, DNS: []*DNSRule{}})
	for _, b := range builtinProfiles {
		var exists int
		ctx.Store.mu.Lock()
		err := ctx.Store.db.QueryRow("SELECT COUNT(*) FROM firewall_profiles WHERE name = ?", b.name).Scan(&exists)
		ctx.Store.mu.Unlock()
		if err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		payload := emptyDoc
		if b.name == "home" {
			if doc, err := buildRuleExport(ctx); err == nil {
				if raw, err := json.Marshal(doc); err == nil {
					payload = raw
				}
			}
		}
		ctx.Store.mu.Lock()
		_, err = ctx.Store.db.Exec(
			"INSERT INTO firewall_profiles (name, label, description, rules_json, updated_at) VALUES (?, ?, ?, ?, ?)",
			b.name, b.label, b.description, string(payload), now)
		ctx.Store.mu.Unlock()
		if err != nil {
			return err
		}
	}
	active, err := ctx.Store.GetMeta("active_profile")
	if err == nil && active == "" {
		_ = ctx.Store.SetMeta("active_profile", "home")
	}
	return nil
}

// ListProfiles returns the active profile slug and all stored profiles.
func ListProfiles(ctx *Ctx) (string, []FirewallProfileSummary, error) {
	if err := EnsureDefaultProfiles(ctx); err != nil {
		return "", nil, err
	}
	active, err := ctx.Store.GetMeta("active_profile")
	if err != nil {
		return "", nil, err
	}
	if active == "" {
		active = "home"
	}
	ctx.Store.mu.Lock()
	rows, err := ctx.Store.db.Query(
		"SELECT name, label, description, rules_json, updated_at FROM firewall_profiles ORDER BY name ASC")
	ctx.Store.mu.Unlock()
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var out []FirewallProfileSummary
	for rows.Next() {
		var name, label, desc, rulesJSON string
		var updated float64
		if err := rows.Scan(&name, &label, &desc, &rulesJSON, &updated); err != nil {
			return "", nil, err
		}
		var doc RuleExport
		_ = json.Unmarshal([]byte(rulesJSON), &doc)
		out = append(out, FirewallProfileSummary{
			Name:        name,
			Label:       label,
			Description: desc,
			BlockCount:  len(doc.Blocks),
			DNSCount:    len(doc.DNS),
			UpdatedAt:   updated,
			Builtin:     isBuiltinProfile(name),
		})
	}
	if out == nil {
		out = []FirewallProfileSummary{}
	}
	return active, out, rows.Err()
}

// SaveProfile snapshots the current live blocks and DNS rules into a named profile.
func SaveProfile(ctx *Ctx, name, label, description string) (string, error) {
	if err := EnsureDefaultProfiles(ctx); err != nil {
		return "", err
	}
	slug := sanitizeProfileSlug(name)
	if slug == "" {
		slug = sanitizeProfileSlug(label)
	}
	if slug == "" {
		return "", fmt.Errorf("profile name is required")
	}
	if strings.TrimSpace(label) == "" {
		label = strings.TrimSpace(name)
	}
	doc, err := buildRuleExport(ctx)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	now := Now()
	ctx.Store.mu.Lock()
	_, err = ctx.Store.db.Exec(
		`INSERT INTO firewall_profiles (name, label, description, rules_json, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET
		   label = CASE WHEN excluded.label != '' THEN excluded.label ELSE firewall_profiles.label END,
		   description = CASE WHEN excluded.description != '' THEN excluded.description ELSE firewall_profiles.description END,
		   rules_json = excluded.rules_json,
		   updated_at = excluded.updated_at`,
		slug, strings.TrimSpace(label), strings.TrimSpace(description), string(raw), now)
	ctx.Store.mu.Unlock()
	if err != nil {
		return "", err
	}
	return slug, nil
}

// ActivateProfile saves the currently active profile's live rules, swaps in
// the target profile's blocks and DNS rules, and reconciles enforcement.
func ActivateProfile(ctx *Ctx, target string) (map[string]any, error) {
	if err := EnsureDefaultProfiles(ctx); err != nil {
		return nil, err
	}
	slug := sanitizeProfileSlug(target)
	if slug == "" {
		return nil, fmt.Errorf("profile name is required")
	}
	var rulesJSON string
	ctx.Store.mu.Lock()
	err := ctx.Store.db.QueryRow("SELECT rules_json FROM firewall_profiles WHERE name = ?", slug).Scan(&rulesJSON)
	ctx.Store.mu.Unlock()
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("profile %q not found", slug)
	}
	if err != nil {
		return nil, err
	}
	var nextDoc RuleExport
	if err := json.Unmarshal([]byte(rulesJSON), &nextDoc); err != nil {
		return nil, fmt.Errorf("corrupt profile rules: %w", err)
	}

	curActive, _ := ctx.Store.GetMeta("active_profile")
	if curActive == "" {
		curActive = "home"
	}
	if curActive == slug {
		// Still persist current rules back to the active profile.
		_, _ = SaveProfile(ctx, curActive, "", "")
		return map[string]any{"ok": true, "active": slug, "blocks": len(nextDoc.Blocks), "dns": len(nextDoc.DNS)}, nil
	}
	if _, err := SaveProfile(ctx, curActive, "", ""); err != nil {
		return nil, err
	}

	// Replace live firewall rules.
	if curBlocks, err := ctx.Store.ListBlocks(); err == nil {
		for _, b := range curBlocks {
			if ctx.Enforcer != nil {
				ctx.Enforcer.Unapply(b)
			}
			_ = ctx.Store.RemoveBlock(b.ID)
		}
	}
	now := Now()
	addedBlocks := 0
	for _, b := range nextDoc.Blocks {
		if b == nil || blockExpired(b, now) || !blockTypes[b.Type] {
			continue
		}
		if b.Action != "allow" {
			b.Action = "block"
		}
		if err := validateImportedBlock(b); err != nil {
			continue
		}
		meta, err := importedRuleMeta(b.ExpiresAt, b.Source, b.Reason, b.AlertID)
		if err != nil {
			continue
		}
		if _, err := ctx.Store.AddBlock(b.Type, b.Action, b.Value, b.AppPath, b.Detail, meta); err == nil {
			addedBlocks++
		}
	}

	// Replace live DNS rules.
	if curDNS, err := ctx.Store.ListDNSRules(); err == nil {
		for _, d := range curDNS {
			_ = ctx.Store.RemoveDNSRule(d.ID)
		}
	}
	addedDNS := 0
	for _, d := range nextDoc.DNS {
		if d == nil || dnsRuleExpired(d, now) || !dnsTypes[d.Type] {
			continue
		}
		meta, err := importedRuleMeta(d.ExpiresAt, d.Source, d.Reason, d.AlertID)
		if err != nil {
			continue
		}
		if ctx.DNSShield != nil {
			if _, err := ctx.DNSShield.AddRule(d.Type, d.Action, d.Value, meta); err == nil {
				addedDNS++
			}
		} else {
			if _, err := ctx.Store.AddDNSRule(d.Type, d.Action, d.Value, d.Detail, meta); err == nil {
				addedDNS++
			}
		}
	}

	if ctx.Enforcer != nil && !ctx.Enforcer.Paused() {
		_, _ = ctx.Enforcer.Reconcile()
	}
	if ctx.DNSShield != nil {
		ctx.DNSShield.Reload()
	}
	if err := ctx.Store.SetMeta("active_profile", slug); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":     true,
		"active": slug,
		"blocks": addedBlocks,
		"dns":    addedDNS,
	}, nil
}

// DeleteProfile removes a custom (non-builtin, non-active) profile.
func DeleteProfile(ctx *Ctx, name string) error {
	slug := sanitizeProfileSlug(name)
	if slug == "" {
		return fmt.Errorf("profile name is required")
	}
	if isBuiltinProfile(slug) {
		return fmt.Errorf("cannot delete built-in profile %q", slug)
	}
	active, _ := ctx.Store.GetMeta("active_profile")
	if active == slug {
		return fmt.Errorf("cannot delete the active profile %q", slug)
	}
	ctx.Store.mu.Lock()
	res, err := ctx.Store.db.Exec("DELETE FROM firewall_profiles WHERE name = ?", slug)
	ctx.Store.mu.Unlock()
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("profile %q not found", slug)
	}
	return nil
}

func handleProfileAction(ctx *Ctx, action string, data map[string]any, w http.ResponseWriter) {
	switch action {
	case "activate":
		res, err := ActivateProfile(ctx, StrOf(data["name"]))
		if err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	case "save":
		slug, err := SaveProfile(ctx, StrOf(data["name"]), StrOf(data["label"]), StrOf(data["description"]))
		if err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "name": slug})
	case "delete":
		if err := DeleteProfile(ctx, StrOf(data["name"])); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeJSON(w, 400, map[string]any{"ok": false, "error": "unknown profile action"})
	}
}
