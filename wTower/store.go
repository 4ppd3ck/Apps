// SQLite event store + in-process event bus with SSE fan-out
// (mirrors monitor/store.py).
package wtower

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go sqlite driver (no cgo)
)

// Schema is the exact schema from store.py (events, blocks, meta tables).
const Schema = `
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    category TEXT NOT NULL,      -- privacy | file | network | system
    kind TEXT NOT NULL,          -- camera_start, mic_stop, file_open, connection, ...
    app TEXT,
    pid INTEGER,
    user TEXT,
    device TEXT,
    path TEXT,
    remote TEXT,
    local TEXT,
    proto TEXT,
    direction TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_cat ON events (category, ts DESC);
CREATE TABLE IF NOT EXISTS traffic_samples (
    ts REAL PRIMARY KEY,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traffic_samples_ts ON traffic_samples (ts);
CREATE TABLE IF NOT EXISTS connection_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity TEXT NOT NULL,
    started_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ended_at REAL,
    missed_snapshots INTEGER NOT NULL DEFAULT 0,
    app TEXT,
    pid TEXT,
    proto TEXT,
    local TEXT,
    remote TEXT,
    scope TEXT,
    state TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_connection_history_last_seen
    ON connection_history (last_seen DESC);
CREATE TABLE IF NOT EXISTS destination_traffic (
    app TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'external', -- external | lan | loopback
    remote_ip TEXT NOT NULL,                -- loopback rows carry "ip:port"
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (app, scope, remote_ip)
);
CREATE INDEX IF NOT EXISTS idx_destination_traffic_last_seen
    ON destination_traffic (last_seen);
CREATE TABLE IF NOT EXISTS app_traffic (
    app TEXT PRIMARY KEY,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_daily (
    day TEXT NOT NULL,           -- local calendar day "2026-11-06"
    kind TEXT NOT NULL,          -- 'app' (per-process totals) | 'domain' (socket-attributed)
    key TEXT NOT NULL,           -- app name / registrable domain (IP-literal fallback)
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, kind, key)
);
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    type TEXT NOT NULL,          -- ip | connection | app
    action TEXT NOT NULL DEFAULT 'block', -- block | allow (allow = exception to blocks)
    value TEXT NOT NULL,         -- ip | ip:port | app name/path
    app_path TEXT,
    detail TEXT,
    status TEXT,                 -- enforced | queued | error | unsupported
    status_detail TEXT,
    expires_at REAL,             -- epoch seconds; NULL/0 = permanent rule
    source TEXT,                 -- manual (dashboard) | whawk (auto-response)
    reason TEXT,
    alert_id TEXT
);
CREATE TABLE IF NOT EXISTS dns_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    type TEXT NOT NULL,          -- domain | list | provider
    action TEXT NOT NULL DEFAULT 'block', -- block | allow (allow = exception)
    value TEXT NOT NULL,         -- domain | file path | wGrid provider name
    detail TEXT,
    expires_at REAL,             -- epoch seconds; NULL/0 = permanent rule
    source TEXT,                 -- manual | whawk
    reason TEXT,
    alert_id TEXT
);
CREATE TABLE IF NOT EXISTS energy_samples (
    ts REAL PRIMARY KEY,
    percent REAL,                -- battery % (NULL on machines without one)
    state TEXT NOT NULL DEFAULT '',  -- discharging | charging | charged | ac | ''
    total_power REAL NOT NULL DEFAULT 0 -- summed per-app power of the sample
);
CREATE INDEX IF NOT EXISTS idx_energy_samples_ts ON energy_samples (ts);
CREATE TABLE IF NOT EXISTS energy_buckets (
    bucket INTEGER NOT NULL,     -- epoch hour (truncated ts/3600)
    app TEXT NOT NULL,
    power REAL NOT NULL DEFAULT 0, -- power-seconds accumulated (energy metric)
    cpu REAL NOT NULL DEFAULT 0,   -- cpu-seconds accumulated (fallback metric)
    PRIMARY KEY (bucket, app)
);
CREATE TABLE IF NOT EXISTS traffic_buckets (
    bucket INTEGER NOT NULL,     -- epoch hour (truncated ts/3600)
    scope TEXT NOT NULL,         -- external | lan | loopback
    app TEXT NOT NULL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, scope, app)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS firewall_profiles (
    name TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    rules_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS lan_devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    custom_name TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    services TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    randomized_mac INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);
`

// Event is one monitoring event. Nullable fields are `any` so they marshal
// to JSON null / SQL NULL exactly like the Python dicts.
type Event struct {
	ID        int64   `json:"id"`
	Ts        float64 `json:"ts"`
	Category  string  `json:"category"`
	Kind      string  `json:"kind"`
	App       any     `json:"app"`
	Pid       any     `json:"pid"`
	User      any     `json:"user"`
	Device    any     `json:"device"`
	Path      any     `json:"path"`
	Remote    any     `json:"remote"`
	Local     any     `json:"local"`
	Proto     any     `json:"proto"`
	Direction any     `json:"direction"`
	Detail    any     `json:"detail"`
}

// Block is one enforcement rule (blocks table row).
type Block struct {
	ID           int64   `json:"id"`
	Ts           float64 `json:"ts"`
	Type         string  `json:"type"`
	Action       string  `json:"action"` // "block" (default) or "allow"
	Value        string  `json:"value"`
	AppPath      *string `json:"app_path"`
	Detail       *string `json:"detail"`
	Status       *string `json:"status"`
	StatusDetail *string `json:"status_detail"`
	ExpiresAt    float64 `json:"expires_at"` // epoch seconds; 0 = permanent
	Source       string  `json:"source"`     // "manual" (default) or "whawk"
	Reason       *string `json:"reason"`
	AlertID      *string `json:"alert_id"`
}

// RuleMeta carries the optional TTL/provenance fields shared by blocks and
// DNS rules. ExpiresAt is the absolute epoch deadline (0 = permanent).
type RuleMeta struct {
	ExpiresAt float64
	Source    string
	Reason    string
	AlertID   string
}

// DNSRule is one DNS-shield rule (dns_rules table row). No status columns:
// DNS rules apply instantly at the next reload, no privilege needed.
type DNSRule struct {
	ID        int64   `json:"id"`
	Ts        float64 `json:"ts"`
	Type      string  `json:"type"` // "domain" | "list" | "provider"
	Action    string  `json:"action"`
	Value     string  `json:"value"`
	Detail    *string `json:"detail"`
	ExpiresAt float64 `json:"expires_at"` // epoch seconds; 0 = permanent
	Source    string  `json:"source"`     // "manual" (default) or "whawk"
	Reason    *string `json:"reason"`
	AlertID   *string `json:"alert_id"`
}

// Store wraps the SQLite database.
type Store struct {
	dbPath string
	db     *sql.DB
	mu     sync.Mutex

	stopOnce sync.Once
	stopCh   chan struct{}

	started       bool
	retentionDays int
	retDone       chan struct{}
}

// NewStore opens (and initialises) the database at dbPath.
func NewStore(dbPath string) (*Store, error) {
	s := &Store{
		dbPath:  dbPath,
		stopCh:  make(chan struct{}),
		retDone: make(chan struct{}),
	}
	if dir := filepath.Dir(dbPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", s.dbPath)
	if err != nil {
		return nil, err
	}
	// Single connection mirrors the Python lock + one connection; also
	// avoids SQLITE_BUSY entirely.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s.db = db
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("pragma journal_mode: %w", err)
	}
	if _, err := db.Exec(Schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if err := migrateBlocksAction(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("blocks migration: %w", err)
	}
	if err := migrateRuleExpiry(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("rule expiry migration: %w", err)
	}
	if err := migrateConnectionBytes(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("connection bytes migration: %w", err)
	}
	if err := migrateDestinationScope(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("destination scope migration: %w", err)
	}
	return s, nil
}

// migrateConnectionBytes adds the per-lifecycle byte counters to
// connection_history (databases created before the site-visit sessions
// existed). Each lifecycle accumulates the socket's cumulative counters,
// which is what makes per-visit byte sums exact.
// tableHasColumn reports whether the table already has that column
// (the shared PRAGMA table_info probe behind the migrations).
func tableHasColumn(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func migrateConnectionBytes(db *sql.DB) error {
	hasBytes, err := tableHasColumn(db, "connection_history", "bytes_in")
	if err != nil {
		return err
	}
	if hasBytes {
		return nil
	}
	for _, col := range []string{"bytes_in", "bytes_out"} {
		if _, err := db.Exec("ALTER TABLE connection_history ADD COLUMN " +
			col + " INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	return nil
}

// migrateDestinationScope rebuilds destination_traffic when it predates the
// scope dimension (SQLite can't alter a PRIMARY KEY in place). Pre-scope
// rows were only ever written with external, socket-attributed IPs, so the
// copy backfills scope='external' byte-for-byte.
func migrateDestinationScope(db *sql.DB) error {
	hasScope, err := tableHasColumn(db, "destination_traffic", "scope")
	if err != nil {
		return err
	}
	if hasScope {
		return nil
	}
	stmts := []string{
		`ALTER TABLE destination_traffic RENAME TO destination_traffic_pre_scope`,
		`CREATE TABLE destination_traffic (
			app TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'external',
			remote_ip TEXT NOT NULL,
			bytes_in INTEGER NOT NULL DEFAULT 0,
			bytes_out INTEGER NOT NULL DEFAULT 0,
			first_seen REAL NOT NULL,
			last_seen REAL NOT NULL,
			PRIMARY KEY (app, scope, remote_ip)
		)`,
		`INSERT INTO destination_traffic
			(app, scope, remote_ip, bytes_in, bytes_out, first_seen, last_seen)
		 SELECT app, 'external', remote_ip, bytes_in, bytes_out, first_seen, last_seen
		 FROM destination_traffic_pre_scope`,
		`DROP TABLE destination_traffic_pre_scope`,
		`CREATE INDEX IF NOT EXISTS idx_destination_traffic_last_seen
			ON destination_traffic (last_seen)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("%q: %w", stmt[:32], err)
		}
	}
	return nil
}

// migrateBlocksAction adds the "action" column to a pre-existing blocks
// table (databases created before allow rules existed; CREATE TABLE IF NOT
// EXISTS alone never alters an existing table).
func migrateBlocksAction(db *sql.DB) error {
	hasAction, err := tableHasColumn(db, "blocks", "action")
	if err != nil {
		return err
	}
	if hasAction {
		return nil
	}
	_, err = db.Exec("ALTER TABLE blocks ADD COLUMN action TEXT NOT NULL DEFAULT 'block'")
	return err
}

// migrateRuleExpiry adds the temporary-rule columns (expires_at / source /
// reason / alert_id) to pre-existing blocks and dns_rules tables (databases
// created before TTL blocks existed; CREATE TABLE IF NOT EXISTS alone never
// alters an existing table).
func migrateRuleExpiry(db *sql.DB) error {
	cols := []struct{ table, col, decl string }{
		{"blocks", "expires_at", "REAL"},
		{"blocks", "source", "TEXT"},
		{"blocks", "reason", "TEXT"},
		{"blocks", "alert_id", "TEXT"},
		{"dns_rules", "expires_at", "REAL"},
		{"dns_rules", "source", "TEXT"},
		{"dns_rules", "reason", "TEXT"},
		{"dns_rules", "alert_id", "TEXT"},
	}
	for _, c := range cols {
		has, err := tableHasColumn(db, c.table, c.col)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		if _, err := db.Exec("ALTER TABLE " + c.table + " ADD COLUMN " +
			c.col + " " + c.decl); err != nil {
			return err
		}
	}
	return nil
}

// Start launches the retention loop.
func (s *Store) Start(retentionDays int) {
	s.mu.Lock()
	s.retentionDays = retentionDays
	s.started = true
	s.mu.Unlock()
	go s.retentionLoop()
}

// Stop signals the retention loop to finish (waits if it was started).
func (s *Store) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if started {
		<-s.retDone
	}
}

// Close closes the underlying database handle.
func (s *Store) Close() error { return s.db.Close() }

// DBPath returns the database file path.
func (s *Store) DBPath() string { return s.dbPath }

func (s *Store) retentionLoop() {
	defer close(s.retDone)
	for {
		select {
		case <-s.stopCh:
			return
		case <-time.After(1800 * time.Second):
		}
		s.runRetentionPass()
	}
}

// runRetentionPass deletes everything older than the current retention
// window (the periodic loop and a fresh retention_days setting share it).
func (s *Store) runRetentionPass() {
	s.mu.Lock()
	days := s.retentionDays
	s.mu.Unlock()
	if days <= 0 {
		return // 0/negative disables automatic purging
	}
	cutoff := Now() - float64(days)*86400
	if _, err := s.DeleteBefore(cutoff); err != nil {
		fmt.Printf("[store] retention error: %v\n", err)
	}
	// the usage rollup keeps its own, longer horizon so the report's
	// 30-day view survives a short event-retention window
	if err := s.pruneUsageDaily(days); err != nil {
		fmt.Printf("[store] usage rollup retention error: %v\n", err)
	}
	// energy buckets ride the same extended horizon (heatmap 7-day view)
	if err := s.pruneEnergy(days); err != nil {
		fmt.Printf("[store] energy retention error: %v\n", err)
	}
	if err := s.pruneTrafficBuckets(days); err != nil {
		fmt.Printf("[store] traffic bucket retention error: %v\n", err)
	}
}

// SetRetention updates the retention window (days) live; the loop picks it
// up on its next pass. days <= 0 disables automatic purging.
func (s *Store) SetRetention(days int) {
	s.mu.Lock()
	s.retentionDays = days
	s.mu.Unlock()
}

func dbStr(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return x
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	default:
		return StrOf(x)
	}
}

// Insert persists one event and sets its ID (mirrors Store.insert).
func (s *Store) Insert(ev *Event) error {
	if ev.Ts == 0 {
		ev.Ts = Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(
		`INSERT INTO events (ts, category, kind, app, pid, user, device, path,`+
			` remote, local, proto, direction, detail)`+
			` VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ev.Ts, ev.Category, ev.Kind, dbStr(ev.App), dbStr(ev.Pid), dbStr(ev.User),
		dbStr(ev.Device), dbStr(ev.Path), dbStr(ev.Remote), dbStr(ev.Local),
		dbStr(ev.Proto), dbStr(ev.Direction), dbStr(ev.Detail))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err == nil {
		ev.ID = id
	}
	return nil
}

// Query fetches events, newest first (mirrors Store.query).
func (s *Store) Query(category string, since float64, limit int, kinds []string) ([]*Event, error) {
	sqlStr := `SELECT id, ts, category, kind, app, pid, user, device, path, remote,` +
		` local, proto, direction, detail FROM events WHERE ts > ?`
	args := []any{since}
	if category != "" {
		sqlStr += " AND category = ?"
		args = append(args, category)
	}
	if len(kinds) > 0 {
		sqlStr += " AND kind IN (" + placeholders(len(kinds)) + ")"
		for _, k := range kinds {
			args = append(args, k)
		}
	}
	sqlStr += " ORDER BY ts DESC LIMIT ?"
	args = append(args, limit)

	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		ev := &Event{}
		var app, user, device, path, remote, local, proto, direction, detail sql.NullString
		var pid sql.NullInt64
		if err := rows.Scan(&ev.ID, &ev.Ts, &ev.Category, &ev.Kind, &app, &pid,
			&user, &device, &path, &remote, &local, &proto, &direction, &detail); err != nil {
			return nil, err
		}
		ev.App = nullAny(app)
		ev.Pid = nullInt(pid)
		ev.User = nullAny(user)
		ev.Device = nullAny(device)
		ev.Path = nullAny(path)
		ev.Remote = nullAny(remote)
		ev.Local = nullAny(local)
		ev.Proto = nullAny(proto)
		ev.Direction = nullAny(direction)
		ev.Detail = nullAny(detail)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func nullInt(v sql.NullInt64) any {
	if !v.Valid {
		return nil
	}
	return v.Int64
}

func placeholders(n int) string {
	b := make([]byte, 0, n*3)
	for i := 0; i < n; i++ {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '?')
	}
	return string(b)
}

func nullAny(v sql.NullString) any {
	if !v.Valid {
		return nil
	}
	return v.String
}

// Counts returns {category: {kind: n}} for events newer than since.
func (s *Store) Counts(since float64) (map[string]map[string]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT category, kind, COUNT(*) FROM events WHERE ts > ?`+
			` GROUP BY category, kind`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int64{}
	for rows.Next() {
		var cat, kind string
		var n int64
		if err := rows.Scan(&cat, &kind, &n); err != nil {
			return nil, err
		}
		if out[cat] == nil {
			out[cat] = map[string]int64{}
		}
		out[cat][kind] = n
	}
	return out, rows.Err()
}

// DeleteBefore removes retained events and network-history samples before
// cutoff. usage_daily is NOT pruned here — it is the report's long-term
// memory and outlives the event tables (see runRetentionPass); only the
// explicit "delete everything" purge wipes it (DeleteUsageDailyAll).
func (s *Store) DeleteBefore(cutoff float64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec("DELETE FROM events WHERE ts < ?", cutoff)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("DELETE FROM traffic_samples WHERE ts < ?", cutoff); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec(
		"DELETE FROM connection_history WHERE COALESCE(ended_at, last_seen) < ?", cutoff); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("DELETE FROM destination_traffic WHERE last_seen < ?", cutoff); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("DELETE FROM app_traffic WHERE last_seen < ?", cutoff); err != nil {
		return 0, err
	}
	if _, err := s.db.Exec("DELETE FROM energy_samples WHERE ts < ?", cutoff); err != nil {
		return 0, err
	}
	return affected, nil
}

// usageRollupMinDays is the floor for usage_daily retention: the report's
// 30-day view must survive the default 7-day event window.
const usageRollupMinDays = 35

// DeleteUsageDailyAll wipes the report rollup (the "delete everything" purge).
func (s *Store) DeleteUsageDailyAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM usage_daily")
	return err
}

// pruneUsageDaily drops rollup days older than max(days, usageRollupMinDays).
// Called from the retention pass only — with auto-purge disabled
// (retention_days <= 0) the rollup grows like every other table.
func (s *Store) pruneUsageDaily(days int) error {
	if days <= 0 {
		return nil
	}
	if days < usageRollupMinDays {
		days = usageRollupMinDays
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM usage_daily WHERE day < ?",
		LocalDay(Now()-float64(days)*86400))
	return err
}

// pruneEnergy drops energy buckets older than the same extended horizon the
// usage rollup keeps (the heatmap's 7-day view must survive a short event
// window); sample rows ride the event horizon via DeleteBefore.
func (s *Store) pruneEnergy(days int) error {
	return s.pruneHourlyTable("energy_buckets", days)
}

// pruneTrafficBuckets drops hourly traffic buckets on the same horizon as energy_buckets.
func (s *Store) pruneTrafficBuckets(days int) error {
	return s.pruneHourlyTable("traffic_buckets", days)
}

func (s *Store) pruneHourlyTable(table string, days int) error {
	if days <= 0 {
		return nil
	}
	if days < usageRollupMinDays {
		days = usageRollupMinDays
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := int64((Now() - float64(days)*86400) / 3600)
	_, err := s.db.Exec("DELETE FROM "+table+" WHERE bucket < ?", cutoff)
	return err
}

// DestinationFirstSeen maps each remote IP to the oldest moment any app was
// seen talking to it (destination_traffic.first_seen is set on insert and
// never updated, so it brackets the whole recording window). The dashboard
// uses it to flag destinations that are new this week.
func (s *Store) DestinationFirstSeen() (map[string]float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT remote_ip, MIN(first_seen) FROM destination_traffic
		 GROUP BY remote_ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]float64{}
	for rows.Next() {
		var ip sql.NullString
		var first float64
		if err := rows.Scan(&ip, &first); err != nil {
			return nil, err
		}
		if ip.Valid && ip.String != "" {
			out[ip.String] = first
		}
	}
	return out, rows.Err()
}

// ActivityBucket is one (app, hour-of-day) connection count for the
// activity heatmap.
type ActivityBucket struct {
	App   string `json:"app"`
	Hour  int    `json:"hour"`
	Count int64  `json:"count"`
}

// ActivityByHour aggregates external connection lifecycles per app and
// local hour-of-day over the window, answering "who calls home at 3am?".
// The hour is computed by SQLite in local time ('localtime' modifier), so
// the buckets line up with the dashboard's clock on every platform.
func (s *Store) ActivityByHour(since float64, scope string) ([]ActivityBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	where := "last_seen >= ?"
	args := []any{since}
	resplit := scope == "lan" || scope == "loopback"
	switch scope {
	case "external":
		where = "scope = 'external' AND last_seen >= ?"
	case "internal":
		where = "scope IN ('internal', 'lan', 'loopback') AND last_seen >= ?"
	case "lan", "loopback":
		// connection_history collapses lan + loopback into scope='internal'
		where = "scope IN ('internal', ?) AND last_seen >= ?"
		args = []any{scope, since}
	}
	if !resplit {
		rows, err := s.db.Query(
			`SELECT COALESCE(app, 'Unknown'),
			        CAST(strftime('%H', started_at, 'unixepoch', 'localtime') AS INTEGER) AS hr,
			        COUNT(*)
			 FROM connection_history
			 WHERE `+where+`
			 GROUP BY app, hr`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []ActivityBucket
		for rows.Next() {
			var b ActivityBucket
			if err := rows.Scan(&b.App, &b.Hour, &b.Count); err != nil {
				return nil, err
			}
			if b.Hour < 0 || b.Hour > 23 {
				continue
			}
			out = append(out, b)
		}
		return out, rows.Err()
	}

	rows, err := s.db.Query(
		`SELECT COALESCE(app, 'Unknown'),
		        CAST(strftime('%H', started_at, 'unixepoch', 'localtime') AS INTEGER) AS hr,
		        COALESCE(remote, ''),
		        COUNT(*)
		 FROM connection_history
		 WHERE `+where+`
		 GROUP BY app, hr, remote`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct {
		app  string
		hour int
	}
	folds := map[key]int64{}
	for rows.Next() {
		var app, remote string
		var hr int
		var cnt int64
		if err := rows.Scan(&app, &hr, &remote, &cnt); err != nil {
			return nil, err
		}
		if hr < 0 || hr > 23 {
			continue
		}
		ip, _, err := splitEndpoint(remote)
		if err != nil || ClassifyIP(ip) != scope {
			continue
		}
		folds[key{app: app, hour: hr}] += cnt
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ActivityBucket, 0, len(folds))
	for k, cnt := range folds {
		out = append(out, ActivityBucket{App: k.app, Hour: k.hour, Count: cnt})
	}
	return out, nil
}

// ConnectionRecord describes one observed connection lifecycle.
type ConnectionRecord struct {
	StartedAt float64  `json:"started_at"`
	LastSeen  float64  `json:"last_seen"`
	EndedAt   *float64 `json:"ended_at"`
	App       string   `json:"app"`
	PID       string   `json:"pid"`
	Protocol  string   `json:"protocol"`
	Local     string   `json:"local"`
	Remote    string   `json:"remote"`
	Scope     string   `json:"scope"`
	State     string   `json:"state"`

	// geo enrichment (filled from the geo cache when available)
	GeoCC      string `json:"geo_cc,omitempty"`
	GeoCountry string `json:"geo_country,omitempty"`
	GeoCity    string `json:"geo_city,omitempty"`
	GeoReverse string `json:"geo_reverse,omitempty"`
	GeoOrg     string `json:"geo_org,omitempty"`
}

type connectionIdentity struct {
	PID      string `json:"pid"`
	App      string `json:"app"`
	Protocol string `json:"protocol"`
	Local    string `json:"local"`
	Remote   string `json:"remote"`
}

// RecordConnectionSnapshot tracks endpoint lifetimes without retaining every
// polling snapshot. Two consecutive missing snapshots mark an endpoint closed.
func (s *Store) RecordConnectionSnapshot(ts float64, connections []map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	active := make(map[string]int64)
	rows, err := tx.Query("SELECT id, identity FROM connection_history WHERE ended_at IS NULL")
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		var identity string
		if err := rows.Scan(&id, &identity); err != nil {
			rows.Close()
			return err
		}
		active[identity] = id
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	seen := make(map[string]bool, len(connections))
	for _, connection := range connections {
		app := nullableText(connection["app"])
		pid := nullableText(connection["pid"])
		protocol := strings.ToUpper(nullableText(connection["proto"]))
		local := formatConnectionEndpoint(connection["local_ip"], connection["local_port"])
		remote := formatConnectionEndpoint(connection["remote_ip"], connection["remote_port"])
		identityBytes, err := json.Marshal(connectionIdentity{
			PID: pid, App: app, Protocol: protocol, Local: local, Remote: remote,
		})
		if err != nil {
			return fmt.Errorf("encode connection identity: %w", err)
		}
		identity := string(identityBytes)
		if seen[identity] {
			continue
		}
		seen[identity] = true
		state := NormalizeConnState(nullableText(connection["state"]))
		if state == "" && protocol == "UDP" {
			state = "BOUND"
		}
		scope := "other"
		switch ClassifyIP(nullableText(connection["remote_ip"])) {
		case "external":
			scope = "external"
		case "lan", "loopback":
			scope = "internal"
		}
		// per-lifecycle bytes (best-effort per-socket counters attached by
		// NetState before the snapshot). Absent on some platforms — an
		// UPDATE without them must keep the previously stored value, not
		// clobber it with zero.
		bytesIn, hasBytesIn := ToInt(connection["bytes_in"])
		bytesOut, hasBytesOut := ToInt(connection["bytes_out"])
		if id, exists := active[identity]; exists {
			if hasBytesIn || hasBytesOut {
				_, err = tx.Exec(
					`UPDATE connection_history SET last_seen=?, missed_snapshots=0,
					 app=?, pid=?, proto=?, local=?, remote=?, scope=?, state=?,
					 bytes_in=?, bytes_out=? WHERE id=?`,
					ts, app, pid, protocol, local, remote, scope, state,
					bytesIn, bytesOut, id)
			} else {
				_, err = tx.Exec(
					`UPDATE connection_history SET last_seen=?, missed_snapshots=0,
					 app=?, pid=?, proto=?, local=?, remote=?, scope=?, state=? WHERE id=?`,
					ts, app, pid, protocol, local, remote, scope, state, id)
			}
		} else {
			_, err = tx.Exec(
				`INSERT INTO connection_history
				 (identity, started_at, last_seen, app, pid, proto, local, remote, scope, state, bytes_in, bytes_out)
				 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
				identity, ts, ts, app, pid, protocol, local, remote, scope, state,
				bytesIn, bytesOut)
		}
		if err != nil {
			return fmt.Errorf("record connection snapshot: %w", err)
		}
	}

	for identity, id := range active {
		if seen[identity] {
			continue
		}
		if _, err := tx.Exec(
			`UPDATE connection_history SET missed_snapshots=missed_snapshots+1,
			 ended_at=CASE WHEN missed_snapshots+1 >= 2 THEN ? ELSE ended_at END,
			 state=CASE WHEN missed_snapshots+1 >= 2 THEN 'CLOSED' ELSE state END
			 WHERE id=? AND ended_at IS NULL`, ts, id); err != nil {
			return fmt.Errorf("close missing connection: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) QueryConnectionHistory(since float64, limit int) ([]*ConnectionRecord, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT started_at, last_seen, ended_at, app, pid, proto, local, remote, scope, state
		 FROM connection_history WHERE last_seen >= ? ORDER BY last_seen DESC LIMIT ?`,
		since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []*ConnectionRecord
	for rows.Next() {
		var record ConnectionRecord
		var ended sql.NullFloat64
		var app, pid, protocol, local, remote, scope sql.NullString
		if err := rows.Scan(
			&record.StartedAt, &record.LastSeen, &ended, &app, &pid,
			&protocol, &local, &remote, &scope, &record.State); err != nil {
			return nil, err
		}
		if ended.Valid {
			record.EndedAt = &ended.Float64
		}
		record.App, record.PID = app.String, pid.String
		record.Protocol, record.Local, record.Remote = protocol.String, local.String, remote.String
		record.Scope = scope.String
		records = append(records, &record)
	}
	return records, rows.Err()
}

// OpenConnectionStarts returns identity -> started_at for every open
// connection-history record, so the live view can render how long each
// endpoint has been connected (first seen -> now).
func (s *Store) OpenConnectionStarts() (map[string]float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		"SELECT identity, started_at FROM connection_history WHERE ended_at IS NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]float64{}
	for rows.Next() {
		var identity string
		var started float64
		if err := rows.Scan(&identity, &started); err != nil {
			return nil, err
		}
		out[identity] = started
	}
	return out, rows.Err()
}

// LifecycleRow is one connection lifecycle as the site-visit aggregation
// consumes it: an external socket's app, remote IP, network-visible span
// and the per-lifecycle byte counters.
type LifecycleRow struct {
	App      string
	RemoteIP string
	Started  float64
	Last     float64
	Ended    *float64
	BytesIn  int64
	BytesOut int64
}

// SiteLifecycles returns external connection lifecycles last seen inside
// the window, oldest first (the merge in sessions.go depends on the order).
// Rows are capped as a runaway guard; the retention window bounds them in
// practice.
func (s *Store) SiteLifecycles(since float64) ([]LifecycleRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT app, remote, started_at, last_seen, ended_at,
		        bytes_in, bytes_out
		 FROM connection_history
		 WHERE scope = 'external' AND last_seen >= ?
		 ORDER BY started_at ASC
		 LIMIT 20000`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LifecycleRow
	for rows.Next() {
		var row LifecycleRow
		var app, remote sql.NullString
		var ended sql.NullFloat64
		if err := rows.Scan(&app, &remote, &row.Started, &row.Last, &ended,
			&row.BytesIn, &row.BytesOut); err != nil {
			return nil, err
		}
		row.App = app.String
		ip, _, err := splitEndpoint(remote.String)
		if err != nil || ip == "" {
			continue
		}
		row.RemoteIP = ip
		if ended.Valid {
			row.Ended = &ended.Float64
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// DestinationDelta is one per-destination byte accumulation produced by the
// connection poll: bytes seen on sockets belonging to (app, scope, remote)
// since the previous counter sample. Remote is the plain IP except for
// loopback sockets, where it is the "ip:port" endpoint — on loopback the
// port (which local service answered) is the only distinguishing part.
type DestinationDelta struct {
	App      string
	Scope    string // ClassifyIP vocabulary: external | lan | loopback
	RemoteIP string
	BytesIn  int64
	BytesOut int64
}

// DestinationTraffic is one persisted per-destination byte total. Bytes are
// cumulative "since first recording" for the (app, scope, remote) triple —
// per-socket counters vanish when a socket closes, so the daemon accumulates
// deltas into this table instead.
type DestinationTraffic struct {
	App       string  `json:"app"`
	Scope     string  `json:"scope,omitempty"`
	RemoteIP  string  `json:"remote_ip"`
	BytesIn   int64   `json:"bytes_in"`
	BytesOut  int64   `json:"bytes_out"`
	FirstSeen float64 `json:"first_seen"`
	LastSeen  float64 `json:"last_seen"`
}

// DestinationSpan aggregates one (app, remote endpoint) group of connection
// lifecycles out of the history: how many connections were observed, for how
// long in total, and how many are still open. Local rides along (not part
// of the grouping) so loopback spans can be keyed by their service port —
// see loopbackDestKey.
type DestinationSpan struct {
	App         string
	Remote      string
	Local       string `json:"-"`
	Connections int64
	Open        int64
	Seconds     float64
	LastSeen    float64
}

// UsageDailyDelta is one per-day byte accumulation for the report rollup:
// the local day bucket, a kind ('app' or 'domain'), the key, and the byte
// deltas to add.
type UsageDailyDelta struct {
	Day      string
	Kind     string
	Key      string
	BytesIn  int64
	BytesOut int64
}

// UsageDailyRow is one aggregated usage_daily row — either per day (trend)
// or per key (apps / domains).
type UsageDailyRow struct {
	Day      string `json:"day,omitempty"`
	Key      string `json:"key"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

// AddUsageDaily accumulates per-day byte deltas into the report rollup
// (UPSERT per (day, kind, key)). The daily trend reads kind='app' only —
// per-process totals count TCP+UDP exactly once; 'domain' rows are
// socket-attributed shares of the same bytes and must never be summed with
// them.
func (s *Store) AddUsageDaily(deltas []UsageDailyDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, d := range deltas {
		if d.Day == "" || d.Kind == "" || d.Key == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO usage_daily (day, kind, key, bytes_in, bytes_out)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(day, kind, key) DO UPDATE SET
			     bytes_in = bytes_in + excluded.bytes_in,
			     bytes_out = bytes_out + excluded.bytes_out`,
			d.Day, d.Kind, d.Key, d.BytesIn, d.BytesOut); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// UsageDailyTrend sums one rollup kind per day over the inclusive local-day
// range — the once-counted byte source for the daily trend chart. kind is
// 'app' (per-process totals, every scope) or one of the scoped per-app kinds
// ('app_external', 'app_lan', 'app_loopback') written alongside it.
func (s *Store) UsageDailyTrend(sinceDay, untilDay, kind string) ([]UsageDailyRow, error) {
	if kind == "" {
		kind = "app"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT day, SUM(bytes_in), SUM(bytes_out) FROM usage_daily
		 WHERE kind = ? AND day >= ? AND day <= ?
		 GROUP BY day ORDER BY day ASC`, kind, sinceDay, untilDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageDailyRow
	for rows.Next() {
		var r UsageDailyRow
		if err := rows.Scan(&r.Day, &r.BytesIn, &r.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageDailyKeys sums the rollup per key for one kind over the inclusive
// local-day range, heaviest total first.
func (s *Store) UsageDailyKeys(kind, sinceDay, untilDay string) ([]UsageDailyRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT key, SUM(bytes_in), SUM(bytes_out) FROM usage_daily
		 WHERE kind = ? AND day >= ? AND day <= ?
		 GROUP BY key ORDER BY SUM(bytes_in) + SUM(bytes_out) DESC`,
		kind, sinceDay, untilDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageDailyRow
	for rows.Next() {
		var r UsageDailyRow
		if err := rows.Scan(&r.Key, &r.BytesIn, &r.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AppSwitchRow is one foreground-app switch event — the screen-time raw
// material. Seed rows (exactly one per device, ts < since) carry the app
// that held the foreground when the window opened.
type AppSwitchRow struct {
	Ts     float64
	App    string
	Device string
	Seed   bool
}

// AppSwitchSpans returns the app_switch events in [since, until] oldest
// first, plus one seed row per device carrying the last switch before the
// window (the report's diffing needs to know what was foreground at `since`).
func (s *Store) AppSwitchSpans(since, until float64) (seeds, rows []AppSwitchRow, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// SQLite's bare-column-with-MAX rule returns the row carrying each
	// device's most recent pre-window switch.
	seedRows, err := s.db.Query(
		`SELECT ts, app, COALESCE(device, ''), MAX(id) FROM events
		 WHERE kind = 'app_switch' AND ts < ?
		 GROUP BY COALESCE(device, '')`, since)
	if err != nil {
		return nil, nil, err
	}
	for seedRows.Next() {
		var r AppSwitchRow
		var app sql.NullString
		if err := seedRows.Scan(&r.Ts, &app, &r.Device, new(int64)); err != nil {
			seedRows.Close()
			return nil, nil, err
		}
		r.App = app.String
		r.Seed = true
		seeds = append(seeds, r)
	}
	seedRows.Close()
	if err := seedRows.Err(); err != nil {
		return nil, nil, err
	}
	winRows, err := s.db.Query(
		`SELECT ts, app, COALESCE(device, '') FROM events
		 WHERE kind = 'app_switch' AND ts >= ? AND ts <= ?
		 ORDER BY ts ASC LIMIT 200000`, since, until)
	if err != nil {
		return nil, nil, err
	}
	defer winRows.Close()
	for winRows.Next() {
		var r AppSwitchRow
		var app sql.NullString
		if err := winRows.Scan(&r.Ts, &app, &r.Device); err != nil {
			return nil, nil, err
		}
		r.App = app.String
		rows = append(rows, r)
	}
	return seeds, rows, winRows.Err()
}

// ProtoSpan is one per-protocol rollup of external connection lifecycles
// (the report's traffic-type lens). Bytes are the per-socket counters —
// TCP-heavy, since UDP sockets often have no observable counters.
type ProtoSpan struct {
	Proto       string  `json:"proto"`
	Connections int64   `json:"connections"`
	Seconds     float64 `json:"seconds"`
	BytesIn     int64   `json:"bytes_in"`
	BytesOut    int64   `json:"bytes_out"`
}

// ProtoSpans aggregates connection lifecycles by protocol over the window
// (rows still visible at `since`). scope filters like DestinationSpans:
// "external" keeps history's scope='external' rows, "lan"/"loopback" re-splits
// the collapsed scope='internal' rows by the remote IP's ClassifyIP class,
// and "" keeps everything. Bytes are the per-socket counters — TCP-heavy,
// since UDP sockets often have no observable counters.
func (s *Store) ProtoSpans(since float64, scope string) ([]ProtoSpan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// group by (proto, remote) so the fine-grained lenses can re-split the
	// collapsed internal rows before the per-proto merge
	query := `SELECT COALESCE(NULLIF(proto, ''), '?'), COALESCE(remote, ''), COUNT(*),
	        SUM(COALESCE(ended_at, last_seen) - started_at),
	        SUM(bytes_in), SUM(bytes_out)
	 FROM connection_history
	 WHERE last_seen >= ?`
	args := []any{since}
	switch scope {
	case "":
	case "external":
		query += " AND scope = 'external'"
	case "lan", "loopback":
		query += " AND scope = 'internal'"
	default:
		return nil, fmt.Errorf("unknown scope %q", scope)
	}
	query += " GROUP BY 1, 2"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byProto := map[string]*ProtoSpan{}
	var order []string
	for rows.Next() {
		var proto, remote string
		var connections, bytesIn, bytesOut int64
		var seconds float64
		if err := rows.Scan(&proto, &remote, &connections, &seconds,
			&bytesIn, &bytesOut); err != nil {
			return nil, err
		}
		// re-split the collapsed "internal" rows when a fine-grained lens
		// asked for one half of them
		if scope == "lan" || scope == "loopback" {
			if ip, _, err := splitEndpoint(remote); err != nil ||
				ClassifyIP(ip) != scope {
				continue
			}
		}
		agg := byProto[proto]
		if agg == nil {
			agg = &ProtoSpan{Proto: proto}
			byProto[proto] = agg
			order = append(order, proto)
		}
		agg.Connections += connections
		agg.Seconds += seconds
		agg.BytesIn += bytesIn
		agg.BytesOut += bytesOut
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]ProtoSpan, 0, len(order))
	for _, proto := range order {
		span := byProto[proto]
		if span.Seconds < 0 {
			span.Seconds = 0
		}
		out = append(out, *span)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BytesIn+out[i].BytesOut > out[j].BytesIn+out[j].BytesOut
	})
	return out, nil
}

// AddDestinationBytes accumulates per-destination byte deltas (UPSERT).
// first_seen is set on insert and never updated, so the row brackets the
// whole recording window for that destination. Rows without a scope are
// external: the callers that predate the scope dimension measured exactly
// that.
func (s *Store) AddDestinationBytes(deltas []DestinationDelta, ts float64) error {
	if len(deltas) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, d := range deltas {
		if d.RemoteIP == "" {
			continue
		}
		app := d.App
		if app == "" {
			app = "Unknown"
		}
		scope := d.Scope
		if scope == "" {
			scope = "external"
		}
		if _, err := tx.Exec(
			`INSERT INTO destination_traffic
				(app, scope, remote_ip, bytes_in, bytes_out, first_seen, last_seen)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(app, scope, remote_ip) DO UPDATE SET
			     bytes_in = bytes_in + excluded.bytes_in,
			     bytes_out = bytes_out + excluded.bytes_out,
			     last_seen = excluded.last_seen`,
			app, scope, d.RemoteIP, d.BytesIn, d.BytesOut, ts, ts); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// DestinationBytes returns per-destination byte totals touched since ts.
// scope filters the ClassifyIP vocabulary ("" = all scopes).
func (s *Store) DestinationBytes(since float64, scope string) ([]DestinationTraffic, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `SELECT app, scope, remote_ip, bytes_in, bytes_out, first_seen, last_seen
		 FROM destination_traffic WHERE last_seen >= ?`
	args := []any{since}
	if scope != "" {
		query += " AND scope = ?"
		args = append(args, scope)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestinationTraffic
	for rows.Next() {
		var t DestinationTraffic
		var app, ip, sc sql.NullString
		if err := rows.Scan(&app, &sc, &ip, &t.BytesIn, &t.BytesOut, &t.FirstSeen, &t.LastSeen); err != nil {
			return nil, err
		}
		t.App, t.RemoteIP, t.Scope = app.String, ip.String, sc.String
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddAppTraffic accumulates per-app byte deltas measured at the process
// level (nettop per-process totals, TCP+UDP). Unlike destination_traffic,
// these totals don't depend on per-socket attribution, so they capture
// QUIC/UDP traffic that has no observable remote endpoint.
func (s *Store) AddAppTraffic(deltas []DestinationDelta, ts float64) error {
	if len(deltas) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, d := range deltas {
		if d.App == "" {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO app_traffic (app, bytes_in, bytes_out, first_seen, last_seen)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(app) DO UPDATE SET
			     bytes_in = bytes_in + excluded.bytes_in,
			     bytes_out = bytes_out + excluded.bytes_out,
			     last_seen = excluded.last_seen`,
			d.App, d.BytesIn, d.BytesOut, ts, ts); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// AppTraffic returns per-app process-level byte totals touched since ts.
func (s *Store) AppTraffic(since float64) ([]DestinationTraffic, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT app, bytes_in, bytes_out, first_seen, last_seen
		 FROM app_traffic WHERE last_seen >= ?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestinationTraffic
	for rows.Next() {
		var t DestinationTraffic
		var app sql.NullString
		if err := rows.Scan(&app, &t.BytesIn, &t.BytesOut, &t.FirstSeen, &t.LastSeen); err != nil {
			return nil, err
		}
		t.App = app.String
		out = append(out, t)
	}
	return out, rows.Err()
}

// DestinationSpans groups connection lifecycles by (app, remote endpoint).
// Seconds sums each lifecycle's duration (started_at -> ended/last seen);
// Open counts lifecycles not yet closed. scope filters on the history
// table's collapsed vocabulary: "external" keeps scope='external' rows,
// "lan"/"loopback" keep scope='internal' rows re-split by the remote IP's
// ClassifyIP class (history never stored the fine-grained value), and ""
// keeps everything.
func (s *Store) DestinationSpans(since float64, scope string) ([]DestinationSpan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `SELECT app, remote, MIN(local), COUNT(*),
	        SUM(CASE WHEN ended_at IS NULL THEN 1 ELSE 0 END),
	        SUM(COALESCE(ended_at, last_seen) - started_at),
	        MAX(last_seen)
	 FROM connection_history
	 WHERE last_seen >= ?`
	args := []any{since}
	switch scope {
	case "":
	case "external":
		query += " AND scope = 'external'"
	case "lan", "loopback":
		query += " AND scope = 'internal'"
	default:
		return nil, fmt.Errorf("unknown scope %q", scope)
	}
	query += " GROUP BY app, remote"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DestinationSpan
	for rows.Next() {
		var span DestinationSpan
		var app, remote, local sql.NullString
		if err := rows.Scan(&app, &remote, &local, &span.Connections,
			&span.Open, &span.Seconds, &span.LastSeen); err != nil {
			return nil, err
		}
		span.App, span.Remote, span.Local = app.String, remote.String, local.String
		if span.Seconds < 0 {
			span.Seconds = 0
		}
		// re-split the collapsed "internal" rows when a fine-grained lens
		// asked for one half of them
		if scope == "lan" || scope == "loopback" {
			if ip, _, err := splitEndpoint(span.Remote); err != nil ||
				ClassifyIP(ip) != scope {
				continue
			}
		}
		out = append(out, span)
	}
	return out, rows.Err()
}

func nullableText(value any) string {
	if value == nil {
		return ""
	}
	text := StrOf(value)
	if text == "None" {
		return ""
	}
	return text
}

func formatConnectionEndpoint(address, port any) string {
	host := nullableText(address)
	if host == "" {
		return ""
	}
	portText := nullableText(port)
	if portText == "" {
		return host
	}
	return host + ":" + portText
}

// InsertTrafficSample stores one aggregate interface-counter snapshot.
func (s *Store) InsertTrafficSample(ts float64, rxBytes, txBytes int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		"INSERT OR REPLACE INTO traffic_samples (ts, rx_bytes, tx_bytes) VALUES (?,?,?)",
		ts, rxBytes, txBytes)
	return err
}

// TrafficSampleBefore returns the latest counter sample at or before ts.
func (s *Store) TrafficSampleBefore(ts float64) (sample TrafficSample, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow(
		"SELECT ts, rx_bytes, tx_bytes FROM traffic_samples WHERE ts <= ? ORDER BY ts DESC LIMIT 1",
		ts)
	err = row.Scan(&sample.Ts, &sample.RxBytes, &sample.TxBytes)
	if err == sql.ErrNoRows {
		return TrafficSample{}, false, nil
	}
	if err != nil {
		return TrafficSample{}, false, err
	}
	return sample, true, nil
}

// FirstTrafficSample returns the oldest retained counter sample.
func (s *Store) FirstTrafficSample() (sample TrafficSample, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT ts, rx_bytes, tx_bytes FROM traffic_samples ORDER BY ts LIMIT 1")
	err = row.Scan(&sample.Ts, &sample.RxBytes, &sample.TxBytes)
	if err == sql.ErrNoRows {
		return TrafficSample{}, false, nil
	}
	if err != nil {
		return TrafficSample{}, false, err
	}
	return sample, true, nil
}

// FirstTrafficSampleAfter returns the first sample at or after ts.
func (s *Store) FirstTrafficSampleAfter(ts float64) (sample TrafficSample, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow(
		"SELECT ts, rx_bytes, tx_bytes FROM traffic_samples WHERE ts >= ? ORDER BY ts LIMIT 1",
		ts)
	err = row.Scan(&sample.Ts, &sample.RxBytes, &sample.TxBytes)
	if err == sql.ErrNoRows {
		return TrafficSample{}, false, nil
	}
	if err != nil {
		return TrafficSample{}, false, err
	}
	return sample, true, nil
}

// ------------------------------------------------------------- blocks ----

// AddBlock inserts a new rule (status "queued"); returns its id. meta may
// carry a TTL deadline and whawk provenance; an empty source means "manual".
func (s *Store) AddBlock(rtype, action, value string, appPath, detail *string,
	meta RuleMeta) (int64, error) {
	if action != "allow" {
		action = "block"
	}
	if meta.Source == "" {
		meta.Source = "manual"
	}
	var reason, alertID any
	if meta.Reason != "" {
		reason = meta.Reason
	}
	if meta.AlertID != "" {
		alertID = meta.AlertID
	}
	var expiresAt any
	if meta.ExpiresAt > 0 {
		expiresAt = meta.ExpiresAt
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(
		`INSERT INTO blocks (ts, type, action, value, app_path, detail, status,`+
			` status_detail, expires_at, source, reason, alert_id)`+
			` VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		Now(), rtype, action, value, appPath, detail, "queued", "not applied yet",
		expiresAt, meta.Source, reason, alertID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateBlockStatus updates status fields for a rule.
func (s *Store) UpdateBlockStatus(bid int64, status, detail string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("UPDATE blocks SET status=?, status_detail=? WHERE id=?",
		status, detail, bid)
	return err
}

const blockCols = `id, ts, type, value, app_path, detail, status, status_detail,` +
	` action, expires_at, source, reason, alert_id`

func scanBlock(scan func(...any) error) (*Block, error) {
	b := &Block{}
	var appPath, detail, status, statusDetail, action, source sql.NullString
	var reason, alertID sql.NullString
	var expiresAt sql.NullFloat64
	if err := scan(&b.ID, &b.Ts, &b.Type, &b.Value, &appPath, &detail,
		&status, &statusDetail, &action, &expiresAt, &source, &reason, &alertID); err != nil {
		return nil, err
	}
	b.AppPath = nullStr(appPath)
	b.Detail = nullStr(detail)
	b.Status = nullStr(status)
	b.StatusDetail = nullStr(statusDetail)
	b.Action = action.String
	if b.Action == "" {
		b.Action = "block" // rows from before the action column existed
	}
	b.ExpiresAt = expiresAt.Float64
	b.Source = source.String
	if b.Source == "" {
		b.Source = "manual" // rows from before the source column existed
	}
	b.Reason = nullStr(reason)
	b.AlertID = nullStr(alertID)
	return b, nil
}

func nullStr(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	s := v.String
	return &s
}

// ListBlocks returns all rules, newest first.
func (s *Store) ListBlocks() ([]*Block, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + blockCols + " FROM blocks ORDER BY ts DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Block
	for rows.Next() {
		b, err := scanBlock(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetBlock returns one rule or nil.
func (s *Store) GetBlock(bid int64) (*Block, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRow("SELECT "+blockCols+" FROM blocks WHERE id=?", bid)
	b, err := scanBlock(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return b, err
}

// RemoveBlock deletes a rule.
func (s *Store) RemoveBlock(bid int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM blocks WHERE id=?", bid)
	return err
}

// ListExpiredBlocks returns the rules whose TTL has lapsed (expires_at set
// and past now), oldest first — the expiry reaper's work list.
func (s *Store) ListExpiredBlocks(now float64) ([]*Block, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT "+blockCols+" FROM blocks"+
		" WHERE expires_at > 0 AND expires_at <= ? ORDER BY expires_at ASC", now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Block
	for rows.Next() {
		b, err := scanBlock(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ----------------------------------------------------------- dns rules ----

// AddDNSRule inserts a DNS-shield rule; returns its id. meta may carry a TTL
// deadline and whawk provenance; an empty source means "manual".
func (s *Store) AddDNSRule(rtype, action, value string, detail *string,
	meta RuleMeta) (int64, error) {
	if action != "allow" {
		action = "block"
	}
	if meta.Source == "" {
		meta.Source = "manual"
	}
	var reason, alertID any
	if meta.Reason != "" {
		reason = meta.Reason
	}
	if meta.AlertID != "" {
		alertID = meta.AlertID
	}
	var expiresAt any
	if meta.ExpiresAt > 0 {
		expiresAt = meta.ExpiresAt
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(
		`INSERT INTO dns_rules (ts, type, action, value, detail,`+
			` expires_at, source, reason, alert_id) VALUES (?,?,?,?,?,?,?,?,?)`,
		Now(), rtype, action, value, detail, expiresAt, meta.Source, reason, alertID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

const dnsRuleCols = `id, ts, type, action, value, detail, expires_at, source, reason, alert_id`

// ListDNSRules returns all DNS rules, newest first.
func (s *Store) ListDNSRules() ([]*DNSRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT " + dnsRuleCols + " FROM dns_rules ORDER BY ts DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DNSRule
	for rows.Next() {
		r, err := scanDNSRule(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListExpiredDNSRules returns the DNS rules whose TTL has lapsed, oldest
// first — the expiry reaper's work list.
func (s *Store) ListExpiredDNSRules(now float64) ([]*DNSRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT "+dnsRuleCols+" FROM dns_rules"+
		" WHERE expires_at > 0 AND expires_at <= ? ORDER BY expires_at ASC", now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DNSRule
	for rows.Next() {
		r, err := scanDNSRule(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanDNSRule(scan func(...any) error) (*DNSRule, error) {
	r := &DNSRule{}
	var detail, reason, alertID sql.NullString
	var source sql.NullString
	var expiresAt sql.NullFloat64
	if err := scan(&r.ID, &r.Ts, &r.Type, &r.Action, &r.Value, &detail,
		&expiresAt, &source, &reason, &alertID); err != nil {
		return nil, err
	}
	r.Detail = nullStr(detail)
	if r.Action == "" {
		r.Action = "block"
	}
	r.ExpiresAt = expiresAt.Float64
	r.Source = source.String
	if r.Source == "" {
		r.Source = "manual" // rows from before the source column existed
	}
	r.Reason = nullStr(reason)
	r.AlertID = nullStr(alertID)
	return r, nil
}

// RemoveDNSRule deletes a DNS rule.
func (s *Store) RemoveDNSRule(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM dns_rules WHERE id=?", id)
	return err
}

// ------------------------------------------------------ energy history ----

// EnergyPoint is one sampled battery/power reading on the drain timeline.
type EnergyPoint struct {
	Ts         float64  `json:"ts"`
	Percent    *float64 `json:"percent"`
	State      string   `json:"state"`
	TotalPower float64  `json:"total_power"`
}

// EnergyDelta is one app's contribution to an energy sample: power in the
// collector's energy metric scaled by the interval (metric-seconds) and CPU
// as real cpu-seconds (pct × interval / 100), both accumulated into the
// hour buckets.
type EnergyDelta struct {
	App   string
	Power float64
	CPU   float64
}

// EnergyAppRow is one app's accumulated energy over a window (ranked table).
type EnergyAppRow struct {
	App   string  `json:"app"`
	Power float64 `json:"power"`
	CPU   float64 `json:"cpu"`
}

// EnergyHourBucket is one weekday×hour heatmap cell with its heaviest app.
type EnergyHourBucket struct {
	Dow    int     `json:"dow"` // 0 = Sunday (strftime %w)
	Hour   int     `json:"hour"`
	Power  float64 `json:"power"`
	TopApp string  `json:"top_app"`
}

// AddEnergySample persists one energy tick: the machine-level reading plus
// per-app deltas UPSERTed into the hour bucket covering ts (mirrors
// AddUsageDaily's accumulate-on-conflict style).
func (s *Store) AddEnergySample(ts float64, percent any, state string,
	totalPower float64, deltas []EnergyDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	var pct any // stays nil → SQL NULL on machines without a battery
	if f, ok := ToFloat(percent); ok {
		pct = f
	}
	if _, err := tx.Exec(
		`INSERT OR REPLACE INTO energy_samples (ts, percent, state, total_power)
		 VALUES (?, ?, ?, ?)`,
		ts, pct, state, totalPower); err != nil {
		tx.Rollback()
		return err
	}
	bucket := int64(ts / 3600)
	for _, d := range deltas {
		if d.App == "" || (d.Power == 0 && d.CPU == 0) {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO energy_buckets (bucket, app, power, cpu)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(bucket, app) DO UPDATE SET
			     power = power + excluded.power,
			     cpu = cpu + excluded.cpu`,
			bucket, d.App, d.Power, d.CPU); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// EnergyTimeline returns the battery/power readings in [since, now], oldest
// first — the drain graph's raw material.
func (s *Store) EnergyTimeline(since float64) ([]EnergyPoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT ts, percent, state, total_power FROM energy_samples
		 WHERE ts >= ? ORDER BY ts ASC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnergyPoint
	for rows.Next() {
		var p EnergyPoint
		var pct sql.NullFloat64
		if err := rows.Scan(&p.Ts, &pct, &p.State, &p.TotalPower); err != nil {
			return nil, err
		}
		if pct.Valid {
			v := pct.Float64
			p.Percent = &v
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AppEnergy sums the hour buckets per app over [sinceBucketHour, now],
// heaviest energy first.
func (s *Store) AppEnergy(sinceBucketHour int64) ([]EnergyAppRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT app, SUM(power), SUM(cpu) FROM energy_buckets
		 WHERE bucket >= ?
		 GROUP BY app ORDER BY SUM(power) DESC, SUM(cpu) DESC`, sinceBucketHour)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnergyAppRow
	for rows.Next() {
		var r EnergyAppRow
		if err := rows.Scan(&r.App, &r.Power, &r.CPU); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EnergyByHour folds the buckets into weekday×hour heatmap cells, each cell
// carrying its total energy and the app that contributed most to it. One
// grouped query (bucket, app) → fold in Go: the cell label is the bucket's
// LOCAL MIDPOINT hour, because in half-hour-offset timezones (UTC+5:30 ...)
// an epoch hour spans two wall-clock hours and the midpoint names the one
// most of the bucket's samples fall in.
func (s *Store) EnergyByHour(sinceBucketHour int64) ([]EnergyHourBucket, error) {
	return s.EnergyByHourForApp(sinceBucketHour, "")
}

// EnergyByHourForApp folds the buckets into weekday×hour heatmap cells,
// optionally filtering to rows whose app name contains heatApp (case-insensitive).
func (s *Store) EnergyByHourForApp(sinceBucketHour int64, heatApp string) ([]EnergyHourBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var (
		rows *sql.Rows
		err  error
	)
	if q := strings.TrimSpace(heatApp); q != "" {
		rows, err = s.db.Query(
			`SELECT bucket, app, SUM(power)
			 FROM energy_buckets WHERE bucket >= ? AND LOWER(app) LIKE ?
			 GROUP BY bucket, app`, sinceBucketHour, "%"+strings.ToLower(q)+"%")
	} else {
		rows, err = s.db.Query(
			`SELECT bucket, app, SUM(power)
			 FROM energy_buckets WHERE bucket >= ?
			 GROUP BY bucket, app`, sinceBucketHour)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type cellKey struct {
		dow, hour int
	}
	type cellFold struct {
		bucket   EnergyHourBucket
		total    float64
		topApp   string
		topPower float64
	}
	folds := map[cellKey]*cellFold{}
	for rows.Next() {
		var bucket int64
		var app string
		var power float64
		if err := rows.Scan(&bucket, &app, &power); err != nil {
			return nil, err
		}
		// midpoint of the epoch hour, in the local zone (see doc comment)
		mid := time.Unix(bucket*3600+1800, 0)
		lt := mid.Local()
		key := cellKey{dow: int(lt.Weekday()), hour: lt.Hour()}
		fold, ok := folds[key]
		if !ok {
			fold = &cellFold{}
			folds[key] = fold
		}
		fold.total += power
		if app != "" && power > fold.topPower {
			fold.topApp, fold.topPower = app, power
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]EnergyHourBucket, 0, len(folds))
	for key, fold := range folds {
		fold.bucket.Dow = key.dow
		fold.bucket.Hour = key.hour
		fold.bucket.Power = fold.total
		fold.bucket.TopApp = fold.topApp
		out = append(out, fold.bucket)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dow != out[j].Dow {
			return out[i].Dow < out[j].Dow
		}
		return out[i].Hour < out[j].Hour
	})
	return out, nil
}

// DeleteEnergyAll wipes the energy history (the "delete everything" purge,
// alongside DeleteUsageDailyAll).
func (s *Store) DeleteEnergyAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.Exec("DELETE FROM energy_samples"); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM energy_buckets")
	return err
}

// DeleteEnergyBucketsBefore drops buckets older than cutoff (the scoped
// "older than N hours" purge — the samples ride DeleteBefore's own cutoff).
func (s *Store) DeleteEnergyBucketsBefore(cutoff float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM energy_buckets WHERE bucket < ?",
		int64(cutoff/3600))
	return err
}

// ---------------------------------------------------------- event bus ----

// EventBus collects events: persisted to SQLite + fanned out to SSE clients.
type EventBus struct {
	store *Store
	mu    sync.Mutex
	subs  map[chan string]bool
}

// NewEventBus creates the bus.
func NewEventBus(store *Store) *EventBus {
	return &EventBus{store: store, subs: map[chan string]bool{}}
}

// Subscribe registers a new SSE subscriber queue (capacity 500 payloads).
func (b *EventBus) Subscribe() chan string {
	q := make(chan string, 500)
	b.mu.Lock()
	b.subs[q] = true
	b.mu.Unlock()
	return q
}

// Unsubscribe removes a subscriber.
func (b *EventBus) Unsubscribe(q chan string) {
	b.mu.Lock()
	delete(b.subs, q)
	b.mu.Unlock()
}

// Publish persists the event and fans the JSON payload out to subscribers.
// Full queues drop their oldest entry to keep the stream live.
func (b *EventBus) Publish(ev *Event) *Event {
	if ev.Ts == 0 {
		ev.Ts = Now()
	}
	if err := b.store.Insert(ev); err != nil {
		fmt.Printf("[bus] store error: %v\n", err)
	}
	b.PublishRaw(map[string]any{"type": "event", "data": ev})
	return ev
}

// PublishRaw fans a non-event payload out to SSE subscribers without
// persisting it (live dashboard messages that are not store events). The
// envelope is the caller's.
func (b *EventBus) PublishRaw(v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		return
	}
	b.mu.Lock()
	subs := make([]chan string, 0, len(b.subs))
	for q := range b.subs {
		subs = append(subs, q)
	}
	b.mu.Unlock()
	for _, q := range subs {
		select {
		case q <- string(payload):
		default:
			// drop oldest, keep stream live
			select {
			case <-q:
			default:
			}
			select {
			case q <- string(payload):
			default:
			}
		}
	}
}

// TrafficHourBucket is one (app, local hour-of-day) byte rollup for the data heatmap.
type TrafficHourBucket struct {
	App      string `json:"app"`
	Hour     int    `json:"hour"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

// AppEnergyHourBucket is one (app, local hour-of-day) energy rollup.
type AppEnergyHourBucket struct {
	App   string  `json:"app"`
	Hour  int     `json:"hour"`
	Power float64 `json:"power"`
	CPU   float64 `json:"cpu"`
}

// DomainDayBucket is one (domain, local day) byte rollup from usage_daily.
type DomainDayBucket struct {
	Domain   string `json:"domain"`
	Day      string `json:"day"`
	BytesIn  int64  `json:"bytes_in"`
	BytesOut int64  `json:"bytes_out"`
}

// AddTrafficBuckets accumulates per-app, per-scope byte deltas into the hourly
// traffic_buckets table covering ts.
func (s *Store) AddTrafficBuckets(ts float64, deltas []DestinationDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	bucket := int64(ts / 3600)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, d := range deltas {
		if d.App == "" || d.Scope == "" || (d.BytesIn == 0 && d.BytesOut == 0) {
			continue
		}
		if _, err := tx.Exec(
			`INSERT INTO traffic_buckets (bucket, scope, app, bytes_in, bytes_out)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(bucket, scope, app) DO UPDATE SET
			     bytes_in = bytes_in + excluded.bytes_in,
			     bytes_out = bytes_out + excluded.bytes_out`,
			bucket, d.Scope, d.App, d.BytesIn, d.BytesOut); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// TrafficByHour folds traffic_buckets into (app, local hour) byte totals.
func (s *Store) TrafficByHour(sinceBucketHour int64, scope string) ([]TrafficHourBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	where := "bucket >= ?"
	args := []any{sinceBucketHour}
	switch scope {
	case "external", "lan", "loopback":
		where = "scope = ? AND bucket >= ?"
		args = []any{scope, sinceBucketHour}
	case "internal":
		where = "scope IN ('lan', 'loopback') AND bucket >= ?"
	}
	rows, err := s.db.Query(
		`SELECT bucket, app, SUM(bytes_in), SUM(bytes_out)
		 FROM traffic_buckets
		 WHERE `+where+`
		 GROUP BY bucket, app`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct {
		app  string
		hour int
	}
	folds := map[key]*TrafficHourBucket{}
	for rows.Next() {
		var bucket int64
		var app string
		var bin, bout int64
		if err := rows.Scan(&bucket, &app, &bin, &bout); err != nil {
			return nil, err
		}
		hour := time.Unix(bucket*3600+1800, 0).Local().Hour()
		k := key{app: app, hour: hour}
		b, ok := folds[k]
		if !ok {
			b = &TrafficHourBucket{App: app, Hour: hour}
			folds[k] = b
		}
		b.BytesIn += bin
		b.BytesOut += bout
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TrafficHourBucket, 0, len(folds))
	for _, b := range folds {
		out = append(out, *b)
	}
	return out, nil
}

// AppEnergyByHour folds energy_buckets into (app, local hour) power and CPU totals.
func (s *Store) AppEnergyByHour(sinceBucketHour int64) ([]AppEnergyHourBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT bucket, app, SUM(power), SUM(cpu)
		 FROM energy_buckets
		 WHERE bucket >= ?
		 GROUP BY bucket, app`, sinceBucketHour)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct {
		app  string
		hour int
	}
	folds := map[key]*AppEnergyHourBucket{}
	for rows.Next() {
		var bucket int64
		var app string
		var power, cpu float64
		if err := rows.Scan(&bucket, &app, &power, &cpu); err != nil {
			return nil, err
		}
		if app == "" {
			continue
		}
		hour := time.Unix(bucket*3600+1800, 0).Local().Hour()
		k := key{app: app, hour: hour}
		b, ok := folds[k]
		if !ok {
			b = &AppEnergyHourBucket{App: app, Hour: hour}
			folds[k] = b
		}
		b.Power += power
		b.CPU += cpu
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]AppEnergyHourBucket, 0, len(folds))
	for _, b := range folds {
		out = append(out, *b)
	}
	return out, nil
}

// EventsByHour aggregates event counts per (app, local hour) for a category
// ("privacy", "file", "system", or "all" for privacy+file).
func (s *Store) EventsByHour(since float64, category string) ([]ActivityBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	where := "ts >= ?"
	args := []any{since}
	switch category {
	case "privacy", "file", "system", "network", "devices", "logins":
		where = "category = ? AND ts >= ?"
		args = []any{category, since}
	case "all", "":
		where = "category IN ('privacy', 'file') AND ts >= ?"
	}
	rows, err := s.db.Query(
		`SELECT COALESCE(NULLIF(app, ''), 'Unknown'),
		        CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS hr,
		        COUNT(*)
		 FROM events
		 WHERE `+where+`
		 GROUP BY COALESCE(NULLIF(app, ''), 'Unknown'), hr`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActivityBucket
	for rows.Next() {
		var b ActivityBucket
		if err := rows.Scan(&b.App, &b.Hour, &b.Count); err != nil {
			return nil, err
		}
		if b.Hour < 0 || b.Hour > 23 {
			continue
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DomainTrafficByDay returns (domain, day) byte totals from usage_daily.
func (s *Store) DomainTrafficByDay(sinceDay, untilDay string) ([]DomainDayBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT key, day, bytes_in, bytes_out
		 FROM usage_daily
		 WHERE kind = 'domain' AND day >= ? AND day <= ?
		 ORDER BY day ASC`, sinceDay, untilDay)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainDayBucket
	for rows.Next() {
		var b DomainDayBucket
		if err := rows.Scan(&b.Domain, &b.Day, &b.BytesIn, &b.BytesOut); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
