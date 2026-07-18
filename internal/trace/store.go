package trace

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var ErrNoSessions = errors.New("no trace sessions")
var ErrEventNotFound = errors.New("trace event not found")
var ErrAmbiguousEvent = errors.New("trace event prefix is ambiguous")

var safeSessionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Store struct {
	home      string
	tracesDir string
	db        *sql.DB
	mu        sync.Mutex
}

func Open(home string) (*Store, error) {
	if home == "" {
		return nil, errors.New("hardno home is required")
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("create hardno home: %w", err)
	}
	tracesDir := filepath.Join(home, "traces")
	if err := os.MkdirAll(tracesDir, 0o700); err != nil {
		return nil, fmt.Errorf("create trace directory: %w", err)
	}
	db, err := sql.Open("sqlite", filepath.Join(home, "index.db"))
	if err != nil {
		return nil, fmt.Errorf("open trace index: %w", err)
	}
	db.SetMaxOpenConns(1)
	store := &Store{home: home, tracesDir: tracesDir, db: db}
	if err := store.initialize(); err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Chmod(filepath.Join(home, "index.db"), 0o600); err != nil {
		db.Close()
		return nil, fmt.Errorf("secure trace index: %w", err)
	}
	return store, nil
}

func (s *Store) initialize() error {
	statements := []string{
		`PRAGMA journal_mode = WAL`,
		`PRAGMA busy_timeout = 5000`,
		`CREATE TABLE IF NOT EXISTS events (
			id TEXT PRIMARY KEY,
			timestamp TEXT NOT NULL,
			session_id TEXT NOT NULL,
			source TEXT NOT NULL,
			agent TEXT NOT NULL,
			action_type TEXT NOT NULL,
			argv TEXT NOT NULL,
			path TEXT NOT NULL,
			domain TEXT NOT NULL,
			decision TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			original_rule_id TEXT NOT NULL DEFAULT '',
			rule_name TEXT NOT NULL,
			reason TEXT NOT NULL,
			policy_layer TEXT NOT NULL DEFAULT '',
			signals TEXT NOT NULL DEFAULT '[]',
			working_directory TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS events_session_timestamp ON events(session_id, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS events_decision ON events(decision)`,
		`CREATE TABLE IF NOT EXISTS session_allowances (
			session_id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			created_at TEXT NOT NULL,
			PRIMARY KEY(session_id, rule_id)
		)`,
	}
	for _, statement := range statements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("initialize trace index: %w", err)
		}
	}
	for _, column := range []struct {
		name       string
		definition string
	}{
		{name: "original_rule_id", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "policy_layer", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "signals", definition: `TEXT NOT NULL DEFAULT '[]'`},
	} {
		if err := s.ensureEventColumn(column.name, column.definition); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureEventColumn(name, definition string) error {
	rows, err := s.db.Query(`PRAGMA table_info(events)`)
	if err != nil {
		return fmt.Errorf("inspect trace schema: %w", err)
	}
	found := false
	for rows.Next() {
		var cid int
		var columnName, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &columnName, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("scan trace schema: %w", err)
		}
		if columnName == name {
			found = true
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close trace schema query: %w", err)
	}
	if found {
		return nil
	}
	if _, err := s.db.Exec(`ALTER TABLE events ADD COLUMN ` + name + ` ` + definition); err != nil {
		return fmt.Errorf("migrate trace schema column %s: %w", name, err)
	}
	return nil
}

func (s *Store) Append(event *Event) error {
	if event == nil {
		return errors.New("trace event is required")
	}
	if event.SessionID == "" {
		return errors.New("trace session id is required")
	}
	if !safeSessionID.MatchString(event.SessionID) {
		return errors.New("trace session id contains unsafe characters")
	}
	if event.ID == "" {
		id, err := randomID()
		if err != nil {
			return err
		}
		event.ID = id
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}

	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode trace event: %w", err)
	}
	line = append(line, '\n')
	argv, err := json.Marshal(event.Argv)
	if err != nil {
		return fmt.Errorf("encode trace argv: %w", err)
	}
	signals, err := json.Marshal(event.Signals)
	if err != nil {
		return fmt.Errorf("encode trace signals: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	filename := filepath.Join(s.tracesDir, event.SessionID+".jsonl")
	file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open JSONL trace: %w", err)
	}
	if _, err := file.Write(line); err != nil {
		file.Close()
		return fmt.Errorf("append JSONL trace: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close JSONL trace: %w", err)
	}

	_, err = s.db.Exec(`INSERT INTO events (
		id, timestamp, session_id, source, agent, action_type, argv, path, domain,
		decision, rule_id, original_rule_id, rule_name, reason, policy_layer, signals, working_directory
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.Timestamp.Format(time.RFC3339Nano), event.SessionID, event.Source,
		event.Agent, event.ActionType, string(argv), event.Path, event.Domain, event.Decision,
		event.RuleID, event.OriginalRuleID, event.RuleName, event.Reason, event.PolicyLayer, string(signals), event.WorkingDir,
	)
	if err != nil {
		return fmt.Errorf("index trace event: %w", err)
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func randomID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate event id: %w", err)
	}
	return hex.EncodeToString(bytes), nil
}
