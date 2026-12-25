package nucleus

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	autonomav1 "github.com/ardikabs/projectautonoma/api/autonoma/v1"
	_ "modernc.org/sqlite"
)

const (
	dbFileName        = "nucleusd.db"
	schemaVersion     = 1
	maintenanceEvery  = 30
	vacuumPagesPerRun = 64
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
	node         TEXT PRIMARY KEY,
	version      TEXT NOT NULL,
	kernel       TEXT NOT NULL,
	last_seen_ns INTEGER,
	batches      INTEGER NOT NULL,
	health_json  TEXT
);

CREATE TABLE IF NOT EXISTS workloads (
	node           TEXT NOT NULL,
	cgroup_id      INTEGER NOT NULL,
	cgroup_path    TEXT NOT NULL,
	namespace      TEXT NOT NULL,
	pod_uid        TEXT NOT NULL,
	pod            TEXT NOT NULL,
	container      TEXT NOT NULL,
	container_id   TEXT NOT NULL,
	systemd_unit   TEXT NOT NULL,
	last_seen_ns   INTEGER,
	touched        INTEGER NOT NULL,
	resources_json TEXT,
	PRIMARY KEY (node, cgroup_id)
);

CREATE TABLE IF NOT EXISTS endpoints (
	node          TEXT NOT NULL,
	cgroup_id     INTEGER NOT NULL,
	direction     INTEGER NOT NULL,
	protocol      INTEGER NOT NULL,
	remote_ip     TEXT NOT NULL,
	remote_port   INTEGER NOT NULL,
	local_port    INTEGER NOT NULL,
	tx_bytes      INTEGER NOT NULL,
	rx_bytes      INTEGER NOT NULL,
	tx_packets    INTEGER NOT NULL,
	rx_packets    INTEGER NOT NULL,
	attempts      INTEGER NOT NULL,
	successes     INTEGER NOT NULL,
	failures      INTEGER NOT NULL,
	active_closes INTEGER NOT NULL,
	retransmits   INTEGER NOT NULL,
	srtt_sum_us   INTEGER NOT NULL,
	srtt_samples  INTEGER NOT NULL,
	first_seen_ns INTEGER,
	last_seen_ns  INTEGER,
	touched       INTEGER NOT NULL,
	PRIMARY KEY (node, cgroup_id, direction, protocol, remote_ip, remote_port, local_port),
	FOREIGN KEY (node, cgroup_id) REFERENCES workloads (node, cgroup_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS signals (
	node        TEXT NOT NULL,
	cgroup_id   INTEGER NOT NULL,
	seq         INTEGER NOT NULL,
	kind        TEXT NOT NULL,
	remote_ip   TEXT NOT NULL,
	remote_port INTEGER NOT NULL,
	reason_code INTEGER NOT NULL,
	time_ns     INTEGER,
	direction   TEXT NOT NULL,
	protocol    TEXT NOT NULL,
	local_port  INTEGER NOT NULL,
	PRIMARY KEY (node, cgroup_id, seq),
	FOREIGN KEY (node, cgroup_id) REFERENCES workloads (node, cgroup_id) ON DELETE CASCADE
);
`

// Persistence backs a Store with a single-writer embedded SQLite WAL database
// (pure-Go modernc.org/sqlite, CGO_ENABLED=0 compatible).
type Persistence struct {
	path string
	db   *sql.DB

	mu                   sync.Mutex
	closed               bool
	lastSyncedGen        uint64
	lastSyncedEvictGen   uint64
	syncsSinceMaint      int
	syncsCommitted       uint64
	checkpointsCompleted uint64
}

// OpenPersistence ensures dataDir exists with 0700 permissions, opens
// <dataDir>/nucleusd.db with WAL mode and bounded maintenance pragmas, and
// initializes or validates the schema.
func OpenPersistence(dataDir string) (*Persistence, error) {
	if dataDir == "" {
		return nil, errors.New("data directory must not be empty")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %q: %w", dataDir, err)
	}
	path := filepath.Join(dataDir, dbFileName)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", path, err)
	}
	// Single exclusive writer connection so session-scoped pragmas stay active.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	if err := configureDB(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite %q: %w", path, err)
	}
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema %q: %w", path, err)
	}
	return &Persistence{path: path, db: db}, nil
}

func configureDB(db *sql.DB) error {
	// auto_vacuum must be applied before tables are created on a fresh DB.
	pragmas := []string{
		"PRAGMA auto_vacuum=INCREMENTAL;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA temp_store=MEMORY;",
	}
	for _, q := range pragmas {
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}

func initSchema(db *sql.DB) error {
	if _, err := db.Exec(schemaSQL); err != nil {
		return err
	}
	var raw string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = db.Exec(`INSERT INTO meta (key, value) VALUES ('schema_version', ?)`, strconv.Itoa(schemaVersion))
		return err
	}
	if err != nil {
		return fmt.Errorf("read schema_version: %w", err)
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid schema_version %q: %w", raw, err)
	}
	if v != schemaVersion {
		return fmt.Errorf("unsupported schema_version %d (want %d)", v, schemaVersion)
	}
	return nil
}

// Path returns the SQLite database file path.
func (p *Persistence) Path() string { return p.path }

// LoadInto hydrates s from SQLite, restoring Store.clock to the maximum loaded
// touched stamp and skipping workloads already expired past s.workloadTTL.
// If expired rows were skipped, s.dirtyGen and s.evictGen are bumped so the
// next Sync prunes them from disk.
func (p *Persistence) LoadInto(s *Store) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("persistence is closed")
	}

	tx, err := p.db.Begin()
	if err != nil {
		return fmt.Errorf("begin load tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	loadedNodes, err := loadNodes(tx)
	if err != nil {
		return err
	}
	loadedWorkloads, maxTouched, skippedStale, err := loadWorkloads(tx, s.now(), s.workloadTTL)
	if err != nil {
		return err
	}
	epMaxTouched, err := loadEndpoints(tx, loadedWorkloads)
	if err != nil {
		return err
	}
	if epMaxTouched > maxTouched {
		maxTouched = epMaxTouched
	}
	if err := loadSignals(tx, loadedWorkloads); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit load tx: %w", err)
	}

	s.mu.Lock()
	s.nodes = loadedNodes
	s.workloads = loadedWorkloads
	if maxTouched > s.clock {
		s.clock = maxTouched
	}
	// Mark baseline synced against the loaded state; if stale rows were skipped
	// on load, bump dirtyGen/evictGen so the next Sync removes them from disk.
	p.lastSyncedGen = s.dirtyGen
	p.lastSyncedEvictGen = s.evictGen
	if skippedStale {
		s.dirtyGen++
		s.evictGen++
	}
	s.mu.Unlock()
	return nil
}

func loadNodes(tx *sql.Tx) (map[string]*node, error) {
	rows, err := tx.Query(`SELECT node, version, kernel, last_seen_ns, batches, health_json FROM nodes`)
	if err != nil {
		return nil, fmt.Errorf("query nodes: %w", err)
	}
	defer rows.Close()

	out := map[string]*node{}
	for rows.Next() {
		var (
			name       string
			version    string
			kernel     string
			lastSeenNS sql.NullInt64
			batches    int64
			healthJSON sql.NullString
		)
		if err := rows.Scan(&name, &version, &kernel, &lastSeenNS, &batches, &healthJSON); err != nil {
			return nil, fmt.Errorf("scan node: %w", err)
		}
		var health *SelfHealthView
		if healthJSON.Valid && healthJSON.String != "" {
			health = new(SelfHealthView)
			if err := json.Unmarshal([]byte(healthJSON.String), health); err != nil {
				return nil, fmt.Errorf("unmarshal health for node %q: %w", name, err)
			}
		}
		out[name] = &node{
			version:  version,
			kernel:   kernel,
			lastSeen: timeFromNullNS(lastSeenNS),
			batches:  uint64(batches),
			health:   health,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate nodes: %w", err)
	}
	return out, nil
}

func loadWorkloads(tx *sql.Tx, now time.Time, ttl time.Duration) (map[workloadKey]*workload, uint64, bool, error) {
	rows, err := tx.Query(`SELECT node, cgroup_id, cgroup_path, namespace, pod_uid, pod, container, container_id, systemd_unit, last_seen_ns, touched, resources_json FROM workloads`)
	if err != nil {
		return nil, 0, false, fmt.Errorf("query workloads: %w", err)
	}
	defer rows.Close()

	out := map[workloadKey]*workload{}
	var maxTouched uint64
	skippedStale := false
	for rows.Next() {
		var (
			nodeName      string
			cgroupID      int64
			cgroupPath    string
			namespace     string
			podUID        string
			pod           string
			container     string
			containerID   string
			systemdUnit   string
			lastSeenNS    sql.NullInt64
			touched       int64
			resourcesJSON sql.NullString
		)
		if err := rows.Scan(
			&nodeName, &cgroupID, &cgroupPath, &namespace, &podUID, &pod,
			&container, &containerID, &systemdUnit, &lastSeenNS, &touched, &resourcesJSON,
		); err != nil {
			return nil, 0, false, fmt.Errorf("scan workload: %w", err)
		}
		lastSeen := timeFromNullNS(lastSeenNS)
		if now.Sub(lastSeen) > ttl {
			skippedStale = true
			continue
		}
		var res *ResourcesView
		if resourcesJSON.Valid && resourcesJSON.String != "" {
			res = new(ResourcesView)
			if err := json.Unmarshal([]byte(resourcesJSON.String), res); err != nil {
				return nil, 0, false, fmt.Errorf("unmarshal resources for (%s,%d): %w", nodeName, uint64(cgroupID), err)
			}
		}
		t := uint64(touched)
		if t > maxTouched {
			maxTouched = t
		}
		key := workloadKey{node: nodeName, cgroupID: uint64(cgroupID)}
		out[key] = &workload{
			node:        key.node,
			cgroupID:    key.cgroupID,
			cgroupPath:  cgroupPath,
			namespace:   namespace,
			podUID:      podUID,
			pod:         pod,
			container:   container,
			containerID: containerID,
			systemdUnit: systemdUnit,
			lastSeen:    lastSeen,
			touched:     t,
			resources:   res,
			endpoints:   map[endpointKey]*endpoint{},
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("iterate workloads: %w", err)
	}
	return out, maxTouched, skippedStale, nil
}

func loadEndpoints(tx *sql.Tx, workloads map[workloadKey]*workload) (uint64, error) {
	rows, err := tx.Query(`SELECT node, cgroup_id, direction, protocol, remote_ip, remote_port, local_port,
		tx_bytes, rx_bytes, tx_packets, rx_packets,
		attempts, successes, failures, active_closes, retransmits,
		srtt_sum_us, srtt_samples, first_seen_ns, last_seen_ns, touched
		FROM endpoints`)
	if err != nil {
		return 0, fmt.Errorf("query endpoints: %w", err)
	}
	defer rows.Close()

	var maxTouched uint64
	for rows.Next() {
		var (
			nodeName     string
			cgroupID     int64
			direction    int64
			protocol     int64
			remoteIP     string
			remotePort   int64
			localPort    int64
			txBytes      int64
			rxBytes      int64
			txPackets    int64
			rxPackets    int64
			attempts     int64
			successes    int64
			failures     int64
			activeCloses int64
			retransmits  int64
			srttSumUs    int64
			srttSamples  int64
			firstSeenNS  sql.NullInt64
			lastSeenNS   sql.NullInt64
			touched      int64
		)
		if err := rows.Scan(
			&nodeName, &cgroupID, &direction, &protocol, &remoteIP, &remotePort, &localPort,
			&txBytes, &rxBytes, &txPackets, &rxPackets,
			&attempts, &successes, &failures, &activeCloses, &retransmits,
			&srttSumUs, &srttSamples, &firstSeenNS, &lastSeenNS, &touched,
		); err != nil {
			return 0, fmt.Errorf("scan endpoint: %w", err)
		}
		w := workloads[workloadKey{node: nodeName, cgroupID: uint64(cgroupID)}]
		if w == nil {
			continue
		}
		t := uint64(touched)
		if t > maxTouched {
			maxTouched = t
		}
		ek := endpointKey{
			direction:  autonomav1.Direction(direction),
			protocol:   autonomav1.Protocol(protocol),
			remoteIP:   remoteIP,
			remotePort: uint32(remotePort),
			localPort:  uint32(localPort),
		}
		w.endpoints[ek] = &endpoint{
			txBytes:      uint64(txBytes),
			rxBytes:      uint64(rxBytes),
			txPackets:    uint64(txPackets),
			rxPackets:    uint64(rxPackets),
			attempts:     uint64(attempts),
			successes:    uint64(successes),
			failures:     uint64(failures),
			activeCloses: uint64(activeCloses),
			retransmits:  uint64(retransmits),
			srttSumUs:    uint64(srttSumUs),
			srttSamples:  uint64(srttSamples),
			firstSeen:    timeFromNullNS(firstSeenNS),
			lastSeen:     timeFromNullNS(lastSeenNS),
			touched:      t,
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate endpoints: %w", err)
	}
	return maxTouched, nil
}

func loadSignals(tx *sql.Tx, workloads map[workloadKey]*workload) error {
	rows, err := tx.Query(`SELECT node, cgroup_id, kind, remote_ip, remote_port, reason_code, time_ns, direction, protocol, local_port
		FROM signals ORDER BY node, cgroup_id, seq`)
	if err != nil {
		return fmt.Errorf("query signals: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			nodeName   string
			cgroupID   int64
			kind       string
			remoteIP   string
			remotePort int64
			reasonCode int64
			timeNS     sql.NullInt64
			direction  string
			protocol   string
			localPort  int64
		)
		if err := rows.Scan(
			&nodeName, &cgroupID, &kind, &remoteIP, &remotePort,
			&reasonCode, &timeNS, &direction, &protocol, &localPort,
		); err != nil {
			return fmt.Errorf("scan signal: %w", err)
		}
		w := workloads[workloadKey{node: nodeName, cgroupID: uint64(cgroupID)}]
		if w == nil {
			continue
		}
		w.signals = append(w.signals, SignalView{
			Kind:       kind,
			RemoteIP:   remoteIP,
			RemotePort: uint32(remotePort),
			ReasonCode: uint32(reasonCode),
			Time:       timeFromNullNS(timeNS),
			Direction:  direction,
			Protocol:   protocol,
			LocalPort:  uint32(localPort),
		})
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate signals: %w", err)
	}
	return nil
}

type nodeSnap struct {
	name     string
	version  string
	kernel   string
	lastSeen time.Time
	batches  uint64
	health   *SelfHealthView
}

type endpointSnap struct {
	key          endpointKey
	txBytes      uint64
	rxBytes      uint64
	txPackets    uint64
	rxPackets    uint64
	attempts     uint64
	successes    uint64
	failures     uint64
	activeCloses uint64
	retransmits  uint64
	srttSumUs    uint64
	srttSamples  uint64
	firstSeen    time.Time
	lastSeen     time.Time
	touched      uint64
}

type workloadSnap struct {
	node           string
	cgroupID       uint64
	cgroupPath     string
	namespace      string
	podUID         string
	pod            string
	container      string
	containerID    string
	systemdUnit    string
	lastSeen       time.Time
	touched        uint64
	resources      *ResourcesView
	endpoints      []endpointSnap
	replaceSignals bool
	signals        []SignalView
}

type storeSnapshot struct {
	dirtyGen  uint64
	evictGen  uint64
	full      bool
	nodes     []nodeSnap
	workloads []workloadSnap
}

func snapshotStore(s *Store, sinceGen, sinceEvictGen uint64) (storeSnapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictStaleLocked()

	if s.dirtyGen == sinceGen {
		return storeSnapshot{}, false
	}

	full := s.evictGen != sinceEvictGen
	snap := storeSnapshot{
		dirtyGen: s.dirtyGen,
		evictGen: s.evictGen,
		full:     full,
	}
	for name, n := range s.nodes {
		if !full && n.dirtyGen <= sinceGen {
			continue
		}
		snap.nodes = append(snap.nodes, nodeSnap{
			name:     name,
			version:  n.version,
			kernel:   n.kernel,
			lastSeen: n.lastSeen,
			batches:  n.batches,
			health:   n.health,
		})
	}
	for _, w := range s.workloads {
		if !full && w.dirtyGen <= sinceGen {
			continue
		}
		ws := workloadSnap{
			node:        w.node,
			cgroupID:    w.cgroupID,
			cgroupPath:  w.cgroupPath,
			namespace:   w.namespace,
			podUID:      w.podUID,
			pod:         w.pod,
			container:   w.container,
			containerID: w.containerID,
			systemdUnit: w.systemdUnit,
			lastSeen:    w.lastSeen,
			touched:     w.touched,
			resources:   w.resources,
		}
		for ek, e := range w.endpoints {
			if !full && e.dirtyGen <= sinceGen {
				continue
			}
			ws.endpoints = append(ws.endpoints, endpointSnap{
				key:          ek,
				txBytes:      e.txBytes,
				rxBytes:      e.rxBytes,
				txPackets:    e.txPackets,
				rxPackets:    e.rxPackets,
				attempts:     e.attempts,
				successes:    e.successes,
				failures:     e.failures,
				activeCloses: e.activeCloses,
				retransmits:  e.retransmits,
				srttSumUs:    e.srttSumUs,
				srttSamples:  e.srttSamples,
				firstSeen:    e.firstSeen,
				lastSeen:     e.lastSeen,
				touched:      e.touched,
			})
		}
		if full || w.signalsDirtyGen > sinceGen {
			ws.replaceSignals = true
			if len(w.signals) > 0 {
				ws.signals = append(make([]SignalView, 0, len(w.signals)), w.signals...)
			}
		}
		snap.workloads = append(snap.workloads, ws)
	}
	return snap, true
}

// Sync sweeps expired workloads in s and, if s mutated since the last committed
// sync, writes the changes atomically in a single SQLite transaction. Idle
// stores perform zero disk writes.
func (p *Persistence) Sync(s *Store) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errors.New("persistence is closed")
	}

	snap, dirty := snapshotStore(s, p.lastSyncedGen, p.lastSyncedEvictGen)
	if !dirty {
		return nil
	}

	if err := p.commitSnapshot(snap); err != nil {
		return err
	}
	p.lastSyncedGen = snap.dirtyGen
	p.lastSyncedEvictGen = snap.evictGen
	p.syncsCommitted++
	p.syncsSinceMaint++
	if p.syncsSinceMaint >= maintenanceEvery {
		if err := p.runMaintenanceLocked(); err != nil {
			return err
		}
		p.syncsSinceMaint = 0
	}
	return nil
}

func (p *Persistence) commitSnapshot(snap storeSnapshot) error {
	tx, err := p.db.Begin()
	if err != nil {
		return fmt.Errorf("begin sync tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if snap.full {
		for _, q := range []string{
			`DELETE FROM signals`,
			`DELETE FROM endpoints`,
			`DELETE FROM workloads`,
			`DELETE FROM nodes`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("clear table (%s): %w", q, err)
			}
		}
	}

	if len(snap.nodes) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO nodes (node, version, kernel, last_seen_ns, batches, health_json)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (node) DO UPDATE SET
				version = excluded.version,
				kernel = excluded.kernel,
				last_seen_ns = excluded.last_seen_ns,
				batches = excluded.batches,
				health_json = excluded.health_json`)
		if err != nil {
			return fmt.Errorf("prepare node upsert: %w", err)
		}
		defer stmt.Close()
		for _, n := range snap.nodes {
			healthJSON, err := marshalNullableJSON(n.health)
			if err != nil {
				return fmt.Errorf("marshal health for node %q: %w", n.name, err)
			}
			if _, err := stmt.Exec(n.name, n.version, n.kernel, nullTimeNS(n.lastSeen), int64(n.batches), healthJSON); err != nil {
				return fmt.Errorf("upsert node %q: %w", n.name, err)
			}
		}
	}

	if len(snap.workloads) > 0 {
		wStmt, err := tx.Prepare(`INSERT INTO workloads (node, cgroup_id, cgroup_path, namespace, pod_uid, pod, container, container_id, systemd_unit, last_seen_ns, touched, resources_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (node, cgroup_id) DO UPDATE SET
				cgroup_path = excluded.cgroup_path,
				namespace = excluded.namespace,
				pod_uid = excluded.pod_uid,
				pod = excluded.pod,
				container = excluded.container,
				container_id = excluded.container_id,
				systemd_unit = excluded.systemd_unit,
				last_seen_ns = excluded.last_seen_ns,
				touched = excluded.touched,
				resources_json = excluded.resources_json`)
		if err != nil {
			return fmt.Errorf("prepare workload upsert: %w", err)
		}
		defer wStmt.Close()

		epStmt, err := tx.Prepare(`INSERT INTO endpoints (
				node, cgroup_id, direction, protocol, remote_ip, remote_port, local_port,
				tx_bytes, rx_bytes, tx_packets, rx_packets,
				attempts, successes, failures, active_closes, retransmits,
				srtt_sum_us, srtt_samples, first_seen_ns, last_seen_ns, touched
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (node, cgroup_id, direction, protocol, remote_ip, remote_port, local_port) DO UPDATE SET
				tx_bytes = excluded.tx_bytes,
				rx_bytes = excluded.rx_bytes,
				tx_packets = excluded.tx_packets,
				rx_packets = excluded.rx_packets,
				attempts = excluded.attempts,
				successes = excluded.successes,
				failures = excluded.failures,
				active_closes = excluded.active_closes,
				retransmits = excluded.retransmits,
				srtt_sum_us = excluded.srtt_sum_us,
				srtt_samples = excluded.srtt_samples,
				first_seen_ns = excluded.first_seen_ns,
				last_seen_ns = excluded.last_seen_ns,
				touched = excluded.touched`)
		if err != nil {
			return fmt.Errorf("prepare endpoint upsert: %w", err)
		}
		defer epStmt.Close()

		var delSigStmt, insSigStmt *sql.Stmt
		for _, w := range snap.workloads {
			resJSON, err := marshalNullableJSON(w.resources)
			if err != nil {
				return fmt.Errorf("marshal resources for (%s,%d): %w", w.node, w.cgroupID, err)
			}
			if _, err := wStmt.Exec(
				w.node, int64(w.cgroupID), w.cgroupPath, w.namespace, w.podUID, w.pod,
				w.container, w.containerID, w.systemdUnit, nullTimeNS(w.lastSeen), int64(w.touched), resJSON,
			); err != nil {
				return fmt.Errorf("upsert workload (%s,%d): %w", w.node, w.cgroupID, err)
			}
			for _, e := range w.endpoints {
				if _, err := epStmt.Exec(
					w.node, int64(w.cgroupID),
					int64(e.key.direction), int64(e.key.protocol), e.key.remoteIP, int64(e.key.remotePort), int64(e.key.localPort),
					int64(e.txBytes), int64(e.rxBytes), int64(e.txPackets), int64(e.rxPackets),
					int64(e.attempts), int64(e.successes), int64(e.failures), int64(e.activeCloses), int64(e.retransmits),
					int64(e.srttSumUs), int64(e.srttSamples), nullTimeNS(e.firstSeen), nullTimeNS(e.lastSeen), int64(e.touched),
				); err != nil {
					return fmt.Errorf("upsert endpoint for (%s,%d): %w", w.node, w.cgroupID, err)
				}
			}
			if !w.replaceSignals {
				continue
			}
			if !snap.full {
				if delSigStmt == nil {
					delSigStmt, err = tx.Prepare(`DELETE FROM signals WHERE node = ? AND cgroup_id = ?`)
					if err != nil {
						return fmt.Errorf("prepare signal delete: %w", err)
					}
					defer delSigStmt.Close()
				}
				if _, err := delSigStmt.Exec(w.node, int64(w.cgroupID)); err != nil {
					return fmt.Errorf("delete signals for (%s,%d): %w", w.node, w.cgroupID, err)
				}
			}
			if len(w.signals) > 0 && insSigStmt == nil {
				insSigStmt, err = tx.Prepare(`INSERT INTO signals (node, cgroup_id, seq, kind, remote_ip, remote_port, reason_code, time_ns, direction, protocol, local_port)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
				if err != nil {
					return fmt.Errorf("prepare signal insert: %w", err)
				}
				defer insSigStmt.Close()
			}
			for i, sig := range w.signals {
				if _, err := insSigStmt.Exec(
					w.node, int64(w.cgroupID), i,
					sig.Kind, sig.RemoteIP, int64(sig.RemotePort), int64(sig.ReasonCode),
					nullTimeNS(sig.Time), sig.Direction, sig.Protocol, int64(sig.LocalPort),
				); err != nil {
					return fmt.Errorf("insert signal %d for (%s,%d): %w", i, w.node, w.cgroupID, err)
				}
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sync tx: %w", err)
	}
	return nil
}

// runMaintenanceLocked truncates the WAL and incrementally vacuums freed pages.
// Caller must hold p.mu.
func (p *Persistence) runMaintenanceLocked() error {
	if _, err := p.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
		return fmt.Errorf("wal_checkpoint(TRUNCATE): %w", err)
	}
	if _, err := p.db.Exec(fmt.Sprintf(`PRAGMA incremental_vacuum(%d);`, vacuumPagesPerRun)); err != nil {
		return fmt.Errorf("incremental_vacuum: %w", err)
	}
	p.checkpointsCompleted++
	return nil
}

// Run periodically calls Sync(s) every interval until ctx is canceled. It does
// not close the database; callers should run a final Sync(s) and Close() after
// stopping writers.
func (p *Persistence) Run(ctx context.Context, s *Store, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := p.Sync(s); err != nil && log != nil {
				log.Error("sqlite sync failed", "path", p.path, "err", err)
			}
		}
	}
}

// Close runs a final WAL truncate checkpoint and incremental vacuum, then
// closes the SQLite handle. Calling Close more than once is a no-op.
func (p *Persistence) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	maintErr := p.runMaintenanceLocked()
	closeErr := p.db.Close()
	return errors.Join(maintErr, closeErr)
}

func nullTimeNS(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UTC().UnixNano(), Valid: true}
}

func timeFromNullNS(ns sql.NullInt64) time.Time {
	if !ns.Valid {
		return time.Time{}
	}
	return time.Unix(0, ns.Int64).UTC()
}

func marshalNullableJSON(v any) (sql.NullString, error) {
	switch x := v.(type) {
	case nil:
		return sql.NullString{}, nil
	case *SelfHealthView:
		if x == nil {
			return sql.NullString{}, nil
		}
	case *ResourcesView:
		if x == nil {
			return sql.NullString{}, nil
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}
