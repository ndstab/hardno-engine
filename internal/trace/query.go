package trace

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const eventColumns = `id, timestamp, session_id, source, agent, action_type, argv, path, domain,
	decision, rule_id, original_rule_id, rule_name, reason, policy_layer, signals, working_directory`

func (s *Store) List(sessionID string, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT ` + eventColumns + ` FROM events`
	args := make([]any, 0, 2)
	if sessionID != "" {
		query += ` WHERE session_id = ?`
		args = append(args, sessionID)
	}
	query += ` ORDER BY timestamp DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query trace events: %w", err)
	}
	defer rows.Close()

	events := make([]Event, 0)
	for rows.Next() {
		event, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate trace events: %w", err)
	}
	return events, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEvent(row rowScanner) (Event, error) {
	var event Event
	var timestamp, argv, signals string
	if err := row.Scan(
		&event.ID, &timestamp, &event.SessionID, &event.Source, &event.Agent,
		&event.ActionType, &argv, &event.Path, &event.Domain, &event.Decision,
		&event.RuleID, &event.OriginalRuleID, &event.RuleName, &event.Reason,
		&event.PolicyLayer, &signals, &event.WorkingDir,
	); err != nil {
		return Event{}, fmt.Errorf("scan trace event: %w", err)
	}
	parsedTimestamp, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return Event{}, fmt.Errorf("parse trace timestamp: %w", err)
	}
	event.Timestamp = parsedTimestamp
	if err := json.Unmarshal([]byte(argv), &event.Argv); err != nil {
		return Event{}, fmt.Errorf("parse trace argv: %w", err)
	}
	if err := json.Unmarshal([]byte(signals), &event.Signals); err != nil {
		return Event{}, fmt.Errorf("parse trace signals: %w", err)
	}
	return event, nil
}

func (s *Store) FindEvent(idPrefix string) (Event, error) {
	if len(idPrefix) < 4 || len(idPrefix) > 32 {
		return Event{}, ErrEventNotFound
	}
	for _, char := range idPrefix {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return Event{}, ErrEventNotFound
		}
	}
	rows, err := s.db.Query(`SELECT `+eventColumns+` FROM events WHERE id LIKE ? ORDER BY timestamp DESC LIMIT 2`, idPrefix+"%")
	if err != nil {
		return Event{}, fmt.Errorf("find trace event: %w", err)
	}
	defer rows.Close()
	var found []Event
	for rows.Next() {
		event, err := scanEvent(rows)
		if err != nil {
			return Event{}, err
		}
		found = append(found, event)
	}
	if len(found) == 0 {
		return Event{}, ErrEventNotFound
	}
	if len(found) > 1 {
		return Event{}, ErrAmbiguousEvent
	}
	return found[0], nil
}

func (s *Store) AllowSession(sessionID, ruleID string) error {
	if !safeSessionID.MatchString(sessionID) {
		return errors.New("session id contains unsafe characters")
	}
	if ruleID == "" {
		return errors.New("rule id is required")
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO session_allowances(session_id, rule_id, created_at) VALUES (?, ?, ?)`, sessionID, ruleID, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("allow rule for session: %w", err)
	}
	return nil
}

func (s *Store) SessionAllows(sessionID, ruleID string) (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM session_allowances WHERE session_id = ? AND rule_id = ?`, sessionID, ruleID).Scan(&count); err != nil {
		return false, fmt.Errorf("query session allowance: %w", err)
	}
	return count > 0, nil
}

func (s *Store) LatestSession() (string, error) {
	var sessionID string
	err := s.db.QueryRow(`SELECT session_id FROM events ORDER BY timestamp DESC LIMIT 1`).Scan(&sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoSessions
	}
	if err != nil {
		return "", fmt.Errorf("query latest trace session: %w", err)
	}
	return sessionID, nil
}

func (s *Store) SessionCount() (int, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(DISTINCT session_id) FROM events`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count trace sessions: %w", err)
	}
	return count, nil
}

func (s *Store) HasDomain(domain string) (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE domain = ?`, domain).Scan(&count); err != nil {
		return false, fmt.Errorf("query trace domain: %w", err)
	}
	return count > 0, nil
}

func (s *Store) RecentExternalDomain(sessionID string, since time.Time) (string, bool, error) {
	var domain string
	err := s.db.QueryRow(`
		SELECT domain
		FROM events
		WHERE session_id = ?
			AND source = 'hook'
			AND action_type = 'network'
			AND rule_id = 'builtin.new-domain'
			AND domain <> ''
			AND timestamp >= ?
		ORDER BY timestamp DESC
		LIMIT 1`, sessionID, since.UTC().Format(time.RFC3339Nano)).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("query recent external domain: %w", err)
	}
	return domain, true, nil
}
