package store

import (
	"context"
	"fmt"
)

type ToolFeedback struct {
	Tool   string `json:"tool"`
	Useful bool   `json:"useful"`
}

func (db *DB) SetToolFeedback(ctx context.Context, tool string, useful bool) error {
	if _, err := db.conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS tool_feedback (
		name TEXT PRIMARY KEY, useful INTEGER NOT NULL CHECK(useful IN (0, 1))
	)`); err != nil {
		return err
	}
	result, err := db.conn.ExecContext(ctx, `INSERT INTO tool_feedback (name, useful)
		SELECT name, ? FROM tools WHERE name = ?
		ON CONFLICT(name) DO UPDATE SET useful = excluded.useful`, useful, tool)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return fmt.Errorf("herramienta fuera del catálogo: %q", tool)
	}
	return err
}

func (db *DB) toolFeedbackExists(ctx context.Context) (bool, error) {
	var exists bool
	err := db.conn.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM sqlite_schema WHERE type='table' AND name='tool_feedback'
	)`).Scan(&exists)
	return exists, err
}

func (db *DB) RemoveToolFeedback(ctx context.Context, tool string) error {
	exists, err := db.toolFeedbackExists(ctx)
	if err != nil || !exists {
		return err
	}
	_, err = db.conn.ExecContext(ctx, `DELETE FROM tool_feedback WHERE name = ?`, tool)
	return err
}

func (db *DB) ListToolFeedback(ctx context.Context) ([]ToolFeedback, error) {
	out := []ToolFeedback{}
	exists, err := db.toolFeedbackExists(ctx)
	if err != nil || !exists {
		return out, err
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT name, useful FROM tool_feedback ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var item ToolFeedback
		if err := rows.Scan(&item.Tool, &item.Useful); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
