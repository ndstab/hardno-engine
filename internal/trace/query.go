package trace

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func (s *Store) List(sessionID string, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT id, timestamp, session_id, source, agent, action_type, argv, path, domain,
		decision, rule_id, rule_name, reason, working_directory
		FROM events`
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
		var event Event
		var timestamp, argv string
		if err := rows.Scan(
			&event.ID, &timestamp, &event.SessionID, &event.Source, &event.Agent,
			&event.ActionType, &argv, &event.Path, &event.Domain, &event.Decision,
			&event.RuleID, &event.RuleName, &event.Reason, &event.WorkingDir,
		); err != nil {
			return nil, fmt.Errorf("scan trace event: %w", err)
		}
		event.Timestamp, err = time.Parse(time.RFC3339Nano, timestamp)
		if err != nil {
			return nil, fmt.Errorf("parse trace timestamp: %w", err)
		}
		if err := json.Unmarshal([]byte(argv), &event.Argv); err != nil {
			return nil, fmt.Errorf("parse trace argv: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate trace events: %w", err)
	}
	return events, nil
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
