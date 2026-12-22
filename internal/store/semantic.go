package store

import (
	"context"
	"errors"
)

var ErrNoSemanticIndex = errors.New("no hay un índice semántico construido")

// SemanticIndex is derived from the catalog and replaces its previous generation atomically.
type SemanticIndex struct {
	Key  string
	Data []byte
}

func (db *DB) SaveSemanticIndex(ctx context.Context, index SemanticIndex, expected []Tool) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the write lock before inspecting the catalog snapshot.
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS semantic_index (
		id INTEGER PRIMARY KEY CHECK(id = 1), generation TEXT NOT NULL, vectors BLOB NOT NULL
	)`); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT name, description, category FROM tools ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var tool Tool
		if err := rows.Scan(&tool.Name, &tool.Description, &tool.Category); err != nil {
			return err
		}
		tool.sanitize()
		if i >= len(expected) || tool.Name != expected[i].Name ||
			tool.Description != expected[i].Description || tool.Category != expected[i].Category {
			return errors.New("cambió el catálogo durante la construcción")
		}
		i++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if i != len(expected) {
		return errors.New("cambió el catálogo durante la construcción")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO semantic_index VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET generation=excluded.generation, vectors=excluded.vectors`, index.Key, index.Data)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) LoadSemanticIndex(ctx context.Context) (SemanticIndex, error) {
	var index SemanticIndex
	var exists bool
	if err := db.conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='semantic_index')`).Scan(&exists); err != nil {
		return index, err
	}
	if !exists {
		return index, ErrNoSemanticIndex
	}
	err := db.conn.QueryRowContext(ctx, `SELECT generation, vectors FROM semantic_index WHERE id=1`).Scan(&index.Key, &index.Data)
	return index, err
}
