// Package store gestiona la persistencia en SQLite (catálogo, cache de
// traducciones y estado local).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
	_ "modernc.org/sqlite"
)

// ErrToolNotFound se retorna cuando no existe una herramienta con el nombre
// solicitado.
var ErrToolNotFound = errors.New("herramienta no encontrada")

// schema define las tablas y triggers necesarios para el catálogo, el cache
// de manuales traducidos y los favoritos del usuario. Se ejecuta de forma
// idempotente (CREATE ... IF NOT EXISTS) en cada Open.
const schema = `
CREATE TABLE IF NOT EXISTS tools (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT NOT NULL UNIQUE,
	version     TEXT NOT NULL,
	description TEXT NOT NULL,
	category    TEXT NOT NULL,
	homepage    TEXT NOT NULL,
	updated_at  TIMESTAMP NOT NULL,
	origin      TEXT NOT NULL DEFAULT 'blackarch'
);

CREATE TABLE IF NOT EXISTS categories (
	name       TEXT PRIMARY KEY,
	tool_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS docs_cache (
	content_hash    TEXT NOT NULL,
	lang            TEXT NOT NULL,
	tool_name       TEXT NOT NULL DEFAULT '',
	original_text   TEXT NOT NULL,
	translated_text TEXT NOT NULL,
	source_type     TEXT NOT NULL DEFAULT '',
	fetched_at      TIMESTAMP NOT NULL,
	PRIMARY KEY (content_hash, lang)
);

CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS favorites (
	tool_name TEXT PRIMARY KEY,
	added_at  TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS search_history (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	query      TEXT NOT NULL,
	created_at TIMESTAMP NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS tools_fts USING fts5(
	name,
	description,
	category,
	content='tools',
	content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS tools_ai AFTER INSERT ON tools BEGIN
	INSERT INTO tools_fts(rowid, name, description, category)
	VALUES (new.id, new.name, new.description, new.category);
END;

CREATE TRIGGER IF NOT EXISTS tools_ad AFTER DELETE ON tools BEGIN
	INSERT INTO tools_fts(tools_fts, rowid, name, description, category)
	VALUES ('delete', old.id, old.name, old.description, old.category);
END;

CREATE TRIGGER IF NOT EXISTS tools_au AFTER UPDATE ON tools BEGIN
	INSERT INTO tools_fts(tools_fts, rowid, name, description, category)
	VALUES ('delete', old.id, old.name, old.description, old.category);
	INSERT INTO tools_fts(rowid, name, description, category)
	VALUES (new.id, new.name, new.description, new.category);
END;
`

// Tool es la representación de una herramienta del catálogo tal como se
// persiste en SQLite.
type Tool struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Homepage    string `json:"homepage"`
	// Origin indica de qué repositorio sale el paquete: "blackarch" (el
	// catálogo oficial) o "arch" (lista curada embebida de los repos de Arch).
	Origin string `json:"origin"`
}

// Orígenes válidos de una herramienta.
const (
	OriginBlackArch = "blackarch"
	OriginArch      = "arch"
)

// DB envuelve la conexión SQLite y expone las operaciones de persistencia
// del catálogo.
type DB struct {
	conn *sql.DB
	path string // vacío para bases en memoria
}

// Open abre (o crea) la base SQLite en dsn y aplica el esquema. dsn puede
// ser una ruta a archivo o ":memory:" para bases en memoria (útil en tests).
func Open(ctx context.Context, dsn string) (*DB, error) {
	onDisk := isFilePath(dsn)
	if onDisk {
		// Se crea con 0600 antes de que SQLite lo haga con el umask del
		// proceso; contiene historial de búsqueda y favoritos.
		if err := rejectNonRegular(dsn); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(dsn, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, privateFileMode)
		if err != nil {
			return nil, fmt.Errorf("store: crear base de datos: %w", err)
		}
		if err := f.Chmod(privateFileMode); err != nil {
			f.Close()
			return nil, fmt.Errorf("store: restringir permisos de la base: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("store: cerrar base de datos: %w", err)
		}
	}

	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: abrir sqlite: %w", err)
	}

	// modernc.org/sqlite no soporta bien accesos concurrentes de escritura;
	// una sola conexión evita errores de "database is locked".
	conn.SetMaxOpenConns(1)

	if err := conn.PingContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("store: conectar a sqlite: %w", err)
	}

	db := &DB{conn: conn}
	if err := db.migrate(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("store: migrar esquema: %w", err)
	}

	if onDisk {
		db.path = dsn
		if err := hardenFiles(dsn); err != nil {
			conn.Close()
			return nil, err
		}
	}

	return db, nil
}

// privateFileMode son los permisos de la base y sus archivos auxiliares.
const privateFileMode = 0o600

// isFilePath indica si dsn es una ruta a archivo plano (no ":memory:" ni URI).
func isFilePath(dsn string) bool {
	return dsn != "" && dsn != ":memory:" && !strings.HasPrefix(dsn, "file:")
}

// hardenFiles fuerza 0600 sobre la base y sus archivos -wal/-shm/-journal
// si existen (también en instalaciones previas creadas con 0644).
func hardenFiles(path string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := rejectNonRegular(path + suffix); err != nil {
			return err
		}
		err := os.Chmod(path+suffix, privateFileMode)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("store: restringir permisos de %s: %w", path+suffix, err)
		}
	}
	return nil
}

// rejectNonRegular falla si path existe y es symlink u otro archivo no
// regular (evita seguir enlaces plantados hacia archivos ajenos).
func rejectNonRegular(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: inspeccionar %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("store: %s no es un archivo regular (symlink o especial)", path)
	}
	return nil
}

// Close cierra la conexión subyacente.
func (db *DB) Close() error {
	if err := db.conn.Close(); err != nil {
		return fmt.Errorf("store: cerrar conexión: %w", err)
	}
	if db.path != "" {
		return hardenFiles(db.path)
	}
	return nil
}

func (db *DB) migrate(ctx context.Context) error {
	if _, err := db.conn.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("store: aplicar esquema: %w", err)
	}
	if err := db.ensureDocsCacheSourceType(ctx); err != nil {
		return fmt.Errorf("store: migrar docs_cache.source_type: %w", err)
	}
	if err := db.ensureToolsOrigin(ctx); err != nil {
		return fmt.Errorf("store: migrar tools.origin: %w", err)
	}
	return nil
}

func originOrDefault(origin string) string {
	if origin == "" {
		return OriginBlackArch
	}
	return origin
}

// ensureToolsOrigin agrega tools.origin a bases anteriores; sus filas son
// todas del catálogo de BlackArch.
func (db *DB) ensureToolsOrigin(ctx context.Context) error {
	rows, err := db.conn.QueryContext(ctx, `PRAGMA table_info(tools)`)
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var (
			cid     int
			name    string
			colType string
			notNull int
			def     sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &def, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "origin" {
			has = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil || has {
		return err
	}
	_, err = db.conn.ExecContext(ctx, `ALTER TABLE tools ADD COLUMN origin TEXT NOT NULL DEFAULT 'blackarch'`)
	return err
}

// ensureDocsCacheSourceType agrega la columna source_type a docs_cache si la
// base fue creada antes de que existiera (SQLite no soporta
// "ALTER TABLE ... ADD COLUMN IF NOT EXISTS"). En bases nuevas la columna ya
// viene del CREATE TABLE y esto es un no-op.
func (db *DB) ensureDocsCacheSourceType(ctx context.Context) error {
	rows, err := db.conn.QueryContext(ctx, `PRAGMA table_info(docs_cache)`)
	if err != nil {
		return fmt.Errorf("inspeccionar columnas de docs_cache: %w", err)
	}
	defer rows.Close()

	var hasSourceType bool
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("leer columna de docs_cache: %w", err)
		}
		if name == "source_type" {
			hasSourceType = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterar columnas de docs_cache: %w", err)
	}

	if hasSourceType {
		return nil
	}

	if _, err := db.conn.ExecContext(ctx, `ALTER TABLE docs_cache ADD COLUMN source_type TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("agregar columna source_type: %w", err)
	}
	return nil
}

// UpsertTools inserta o actualiza tools dentro de una única transacción y
// recalcula los contadores de categories a partir del estado resultante.
func (db *DB) UpsertTools(ctx context.Context, tools []Tool) error {
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: iniciar transacción: %w", err)
	}
	defer tx.Rollback()

	if err := upsertTools(ctx, tx, tools); err != nil {
		return err
	}
	if err := refreshCategories(ctx, tx); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: confirmar transacción: %w", err)
	}

	return nil
}

const metaSyncedAt = "catalog_synced_at"

// ReplaceCatalog reemplaza el catálogo por tools en una única transacción:
// upsert de las herramientas recibidas, borrado de las que ya no están
// (favoritos e historial no se tocan), recálculo de categories y marca de
// sincronización completada. Ante cualquier error se hace rollback y el
// catálogo previo queda intacto.
func (db *DB) ReplaceCatalog(ctx context.Context, tools []Tool) error {
	return db.replaceCatalog(ctx, tools, false)
}

// SeedCatalog initializes an empty database with the offline starter set.
func (db *DB) SeedCatalog(ctx context.Context, tools []Tool) error {
	return db.replaceCatalog(ctx, tools, true)
}

func (db *DB) replaceCatalog(ctx context.Context, tools []Tool, starter bool) error {
	if len(tools) == 0 {
		return errors.New("store: catálogo vacío, no se reemplaza")
	}
	tx, err := db.conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: iniciar transacción: %w", err)
	}
	defer tx.Rollback()

	if starter {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM tools)").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errors.New("el catálogo inicial solo se puede cargar en una base vacía")
		}
	}
	if err := upsertTools(ctx, tx, tools); err != nil {
		return err
	}

	keep := make(map[string]struct{}, len(tools))
	for _, t := range tools {
		keep[t.Name] = struct{}{}
	}
	rows, err := tx.QueryContext(ctx, `SELECT name FROM tools`)
	if err != nil {
		return fmt.Errorf("store: listar tools existentes: %w", err)
	}
	var stale []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("store: leer tool existente: %w", err)
		}
		if _, ok := keep[name]; !ok {
			stale = append(stale, name)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: iterar tools existentes: %w", err)
	}
	rows.Close()
	for _, name := range stale {
		if _, err := tx.ExecContext(ctx, `DELETE FROM tools WHERE name = ?`, name); err != nil {
			return fmt.Errorf("store: borrar tool obsoleta %q: %w", name, err)
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM categories`); err != nil {
		return fmt.Errorf("store: limpiar categories: %w", err)
	}
	if err := refreshCategories(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, metaSyncedAt, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("store: marcar sincronización: %w", err)
	}
	source := "remote"
	if starter {
		source = "starter"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES ('catalog_source', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, source); err != nil {
		return fmt.Errorf("store: guardar origen del catálogo: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: confirmar transacción: %w", err)
	}
	return nil
}

// IsStarterCatalog identifies an offline starter catalogue.
func (db *DB) IsStarterCatalog(ctx context.Context) (bool, error) {
	var starter bool
	err := db.conn.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM meta WHERE key = 'catalog_source' AND value = 'starter'
	)`).Scan(&starter)
	return starter, err
}

// IsSynced indica si hay un catálogo utilizable: debe haber herramientas.
// Bases anteriores a la marca de sincronización (sin fila en meta) con
// herramientas se consideran sincronizadas (migración suave). Una base sin
// herramientas nunca lo está, aunque exista el archivo (sync fallida).
func (db *DB) IsSynced(ctx context.Context) (bool, error) {
	var n int
	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools`).Scan(&n); err != nil {
		return false, fmt.Errorf("store: contar tools: %w", err)
	}
	return n > 0, nil
}

// HasSyncMarker indica si meta contiene la marca catalog_synced_at. Una base
// con herramientas pero sin marca (anterior a la marca) sigue siendo
// IsSynced, pero el llamador puede avisar que conviene correr update.
func (db *DB) HasSyncMarker(ctx context.Context) (bool, error) {
	var n int
	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM meta WHERE key = ?`, metaSyncedAt).Scan(&n); err != nil {
		return false, fmt.Errorf("store: leer marca de sincronización: %w", err)
	}
	return n > 0, nil
}

// CountUncategorized devuelve cuántas herramientas tienen categoría vacía.
func (db *DB) CountUncategorized(ctx context.Context) (int, error) {
	var n int
	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools WHERE category = ''`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: contar tools sin categoría: %w", err)
	}
	return n, nil
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	PrepareContext(context.Context, string) (*sql.Stmt, error)
}

func refreshCategories(ctx context.Context, tx execer) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO categories (name, tool_count)
		SELECT category, COUNT(*) FROM tools GROUP BY category
		ON CONFLICT(name) DO UPDATE SET tool_count = excluded.tool_count
	`); err != nil {
		return fmt.Errorf("store: actualizar categories: %w", err)
	}
	return nil
}

func upsertTools(ctx context.Context, tx execer, tools []Tool) error {
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO tools (name, version, description, category, homepage, updated_at, origin)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			version     = excluded.version,
			description = excluded.description,
			category    = excluded.category,
			homepage    = excluded.homepage,
			origin      = excluded.origin,
			updated_at  = excluded.updated_at
	`)
	if err != nil {
		return fmt.Errorf("store: preparar upsert de tools: %w", err)
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for _, t := range tools {
		if _, err := stmt.ExecContext(ctx, t.Name, t.Version, t.Description, t.Category, t.Homepage, now, originOrDefault(t.Origin)); err != nil {
			return fmt.Errorf("store: upsert tool %q: %w", t.Name, err)
		}
	}
	return nil
}

// Stats devuelve la cantidad total de herramientas y categorías registradas.
func (db *DB) Stats(ctx context.Context) (toolCount int, categoryCount int, err error) {
	if err = db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools`).Scan(&toolCount); err != nil {
		return 0, 0, fmt.Errorf("store: contar tools: %w", err)
	}
	if err = db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM categories`).Scan(&categoryCount); err != nil {
		return 0, 0, fmt.Errorf("store: contar categories: %w", err)
	}
	return toolCount, categoryCount, nil
}

// SearchAny busca herramientas cuyo name, description o category contenga
// AL MENOS UNO de terms (semántica OR, a diferencia del AND implícito de
// Search), ordenadas por relevancia (bm25) y acotadas a limit resultados. Si
// category no está vacío, restringe los resultados a esa categoría exacta.
//
// Pensada para narrowing de candidatos a partir de una consulta en lenguaje
// natural (ver internal/assist): con AND, la mayoría de las palabras de una
// frase libre no aparecen todas juntas en ninguna herramienta y la búsqueda
// no devuelve nada útil; con OR se maximiza el recall del candidateo local
// para que el filtrado fino quede en manos del llamador.
func (db *DB) SearchAny(ctx context.Context, terms []string, category string, limit int) ([]Tool, error) {
	if len(terms) == 0 {
		return nil, nil
	}

	sqlQuery := `
		SELECT tools.name, tools.version, tools.description, tools.category, tools.homepage, tools.origin
		FROM tools_fts
		JOIN tools ON tools.id = tools_fts.rowid
		WHERE tools_fts MATCH ?
	`
	args := []any{ftsAnyQuery(terms)}

	if category != "" {
		sqlQuery += " AND tools.category = ?"
		args = append(args, category)
	}
	sqlQuery += " ORDER BY rank LIMIT ?"
	args = append(args, limit)

	rows, err := db.conn.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("store: buscar tools (any): %w", err)
	}
	defer rows.Close()

	var tools []Tool
	for rows.Next() {
		var t Tool
		if err := rows.Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin); err != nil {
			return nil, fmt.Errorf("store: leer resultado de búsqueda (any): %w", err)
		}
		t.sanitize()
		tools = append(tools, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar resultados de búsqueda (any): %w", err)
	}

	return tools, nil
}

// ftsAnyQuery convierte terms en una expresión MATCH de FTS5 con semántica
// OR: cada término se envuelve entre comillas dobles como frase literal
// (mismo escapeo de comillas que query.FTSMatch) y se unen con " OR ".
func ftsAnyQuery(terms []string) string {
	quoted := make([]string, 0, len(terms))
	seen := make(map[string]struct{}, len(terms))
	for _, t := range terms {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		quoted = append(quoted, `"`+strings.ReplaceAll(t, `"`, `""`)+`"`)
	}
	return strings.Join(quoted, " OR ")
}

// Category representa una categoría del catálogo junto con la cantidad de
// herramientas que contiene.
type Category struct {
	Name      string `json:"name"`
	ToolCount int    `json:"tool_count"`
}

// ListCategories devuelve todas las categorías ordenadas alfabéticamente.
func (db *DB) ListCategories(ctx context.Context) ([]Category, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT name, tool_count FROM categories ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: listar categories: %w", err)
	}
	defer rows.Close()

	var categories []Category
	for rows.Next() {
		var c Category
		if err := rows.Scan(&c.Name, &c.ToolCount); err != nil {
			return nil, fmt.Errorf("store: leer category: %w", err)
		}
		c.Name = textsafe.Sanitize(c.Name)
		categories = append(categories, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar categories: %w", err)
	}

	return categories, nil
}

// GetTool obtiene los metadatos de una herramienta por nombre exacto. Si no
// existe, retorna un error que envuelve ErrToolNotFound.
func (db *DB) GetTool(ctx context.Context, name string) (Tool, error) {
	var t Tool
	err := db.conn.QueryRowContext(ctx, `
		SELECT name, version, description, category, homepage, origin
		FROM tools WHERE name = ?
	`, name).Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin)

	if errors.Is(err, sql.ErrNoRows) {
		return Tool{}, fmt.Errorf("store: %q: %w", name, ErrToolNotFound)
	}
	t.sanitize()
	if err != nil {
		return Tool{}, fmt.Errorf("store: obtener tool %q: %w", name, err)
	}

	return t, nil
}

// ListToolsByCategory devuelve todas las herramientas de category ordenadas
// alfabéticamente. A diferencia de Search, no pasa por el índice FTS5: se usa
// para poblar el panel central de la TUI cuando todavía no hay texto de
// búsqueda cargado.
func (db *DB) ListToolsByCategory(ctx context.Context, category string) ([]Tool, error) {
	rows, err := db.conn.QueryContext(ctx, `
		SELECT name, version, description, category, homepage, origin
		FROM tools WHERE category = ? ORDER BY name ASC
	`, category)
	if err != nil {
		return nil, fmt.Errorf("store: listar tools de categoría %q: %w", category, err)
	}
	defer rows.Close()

	var tools []Tool
	for rows.Next() {
		var t Tool
		if err := rows.Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin); err != nil {
			return nil, fmt.Errorf("store: leer tool de categoría %q: %w", category, err)
		}
		t.sanitize()
		tools = append(tools, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar tools de categoría %q: %w", category, err)
	}

	return tools, nil
}

// AddFavorite marca toolName como favorito. Es idempotente: marcar dos veces
// la misma herramienta no es un error.
func (db *DB) AddFavorite(ctx context.Context, toolName string) error {
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO favorites (tool_name, added_at) VALUES (?, ?)
		ON CONFLICT(tool_name) DO NOTHING
	`, toolName, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("store: agregar favorito %q: %w", toolName, err)
	}
	return nil
}

// RemoveFavorite desmarca toolName como favorito. Es idempotente: quitar una
// herramienta que no estaba marcada no es un error.
func (db *DB) RemoveFavorite(ctx context.Context, toolName string) error {
	if _, err := db.conn.ExecContext(ctx, `DELETE FROM favorites WHERE tool_name = ?`, toolName); err != nil {
		return fmt.Errorf("store: quitar favorito %q: %w", toolName, err)
	}
	return nil
}

// ListFavorites devuelve los nombres de todas las herramientas marcadas como
// favoritas.
func (db *DB) ListFavorites(ctx context.Context) ([]string, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT tool_name FROM favorites ORDER BY tool_name ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: listar favoritos: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("store: leer favorito: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar favoritos: %w", err)
	}

	return names, nil
}

// ListFavoriteTools devuelve los metadatos completos de las herramientas
// marcadas como favoritas, ordenadas alfabéticamente.
func (db *DB) ListFavoriteTools(ctx context.Context) ([]Tool, error) {
	rows, err := db.conn.QueryContext(ctx, `
		SELECT tools.name, tools.version, tools.description, tools.category, tools.homepage, tools.origin
		FROM favorites
		JOIN tools ON tools.name = favorites.tool_name
		ORDER BY tools.name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("store: listar herramientas favoritas: %w", err)
	}
	defer rows.Close()

	var tools []Tool
	for rows.Next() {
		var t Tool
		if err := rows.Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin); err != nil {
			return nil, fmt.Errorf("store: leer herramienta favorita: %w", err)
		}
		t.sanitize()
		tools = append(tools, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar herramientas favoritas: %w", err)
	}

	return tools, nil
}

// searchHistoryLimit es la cantidad máxima de entradas que se conservan en
// search_history; al insertar una nueva se descartan las más antiguas.
const searchHistoryLimit = 20

// AddSearchHistory registra query como una búsqueda reciente (usada por el
// comando `search` y por el autocompletado del TUI), recortando el
// historial a las últimas searchHistoryLimit entradas. Las queries vacías o
// en blanco no se registran.
func (db *DB) AddSearchHistory(ctx context.Context, query string) error {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}

	if _, err := db.conn.ExecContext(ctx, `
		INSERT INTO search_history (query, created_at) VALUES (?, ?)
	`, query, time.Now().UTC()); err != nil {
		return fmt.Errorf("store: agregar historial de búsqueda: %w", err)
	}

	if _, err := db.conn.ExecContext(ctx, `
		DELETE FROM search_history WHERE id NOT IN (
			SELECT id FROM search_history ORDER BY id DESC LIMIT ?
		)
	`, searchHistoryLimit); err != nil {
		return fmt.Errorf("store: recortar historial de búsqueda: %w", err)
	}

	return nil
}

// ListSearchHistory devuelve hasta limit queries recientes sin duplicados,
// de la más reciente a la más antigua.
func (db *DB) ListSearchHistory(ctx context.Context, limit int) ([]string, error) {
	rows, err := db.conn.QueryContext(ctx, `
		SELECT query FROM search_history
		GROUP BY query
		ORDER BY MAX(id) DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: listar historial de búsqueda: %w", err)
	}
	defer rows.Close()

	var queries []string
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			return nil, fmt.Errorf("store: leer historial de búsqueda: %w", err)
		}
		queries = append(queries, q)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterar historial de búsqueda: %w", err)
	}

	return queries, nil
}

// SourceTypeAIGenerated identifica, en docs_cache.source_type, las entradas
// generadas por IA vía translate.GenerateDoc (a diferencia de las entradas de
// traducción, que dejan source_type en cadena vacía).
const SourceTypeAIGenerated = "ai_generated"

// aiGeneratedCacheLang es el valor fijo de lang usado para las entradas de
// docs_cache con source_type = SourceTypeAIGenerated. No es un idioma real:
// solo evita colisiones en la clave primaria (content_hash, lang) con
// entradas de traducción, cuyo content_hash se calcula sobre el texto
// original y no sobre los metadatos de la herramienta.
const aiGeneratedCacheLang = "ai"

// CachedDoc es una entrada de docs_cache generada por IA: contentHash se
// calcula sobre los metadatos de la herramienta (nombre+descripción+
// categoría), no sobre el resultado, para poder detectar cuándo vale la pena
// regenerar si esos metadatos cambian.
type CachedDoc struct {
	ContentHash string
	ToolName    string
	Content     string
}

// SaveAIGeneratedDoc guarda (o reemplaza) la documentación generada por IA
// para una herramienta, indexada por doc.ContentHash.
func (db *DB) SaveAIGeneratedDoc(ctx context.Context, doc CachedDoc) error {
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO docs_cache (content_hash, lang, tool_name, original_text, translated_text, source_type, fetched_at)
		VALUES (?, ?, ?, '', ?, ?, ?)
		ON CONFLICT(content_hash, lang) DO UPDATE SET
			tool_name       = excluded.tool_name,
			translated_text = excluded.translated_text,
			source_type     = excluded.source_type,
			fetched_at      = excluded.fetched_at
	`, doc.ContentHash, aiGeneratedCacheLang, doc.ToolName, doc.Content, SourceTypeAIGenerated, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("store: guardar documentación generada por IA: %w", err)
	}
	return nil
}

// GetAIGeneratedDoc busca en docs_cache una documentación generada por IA
// para contentHash. El filtro por source_type evita devolver una entrada de
// traducción que por casualidad comparta content_hash. El segundo valor de
// retorno indica si hubo hit.
func (db *DB) GetAIGeneratedDoc(ctx context.Context, contentHash string) (string, bool, error) {
	var content string
	err := db.conn.QueryRowContext(ctx, `
		SELECT translated_text FROM docs_cache
		WHERE content_hash = ? AND lang = ? AND source_type = ?
	`, contentHash, aiGeneratedCacheLang, SourceTypeAIGenerated).Scan(&content)

	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: consultar documentación generada por IA: %w", err)
	}

	return content, true, nil
}

// CachedTranslation es una entrada de docs_cache: la traducción de un texto
// original (identificado por su hash SHA-256) a un idioma destino.
type CachedTranslation struct {
	ContentHash    string
	ToolName       string
	OriginalText   string
	TranslatedText string
	Lang           string
}

// GetCachedTranslation busca en docs_cache una traducción ya calculada para
// contentHash y lang. El segundo valor de retorno indica si hubo hit.
func (db *DB) GetCachedTranslation(ctx context.Context, contentHash, lang string) (string, bool, error) {
	var translated string
	err := db.conn.QueryRowContext(ctx, `
		SELECT translated_text FROM docs_cache WHERE content_hash = ? AND lang = ?
	`, contentHash, lang).Scan(&translated)

	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: consultar docs_cache: %w", err)
	}

	return translated, true, nil
}

// SaveCachedTranslation guarda (o reemplaza) una traducción en docs_cache,
// indexada por content_hash y lang.
func (db *DB) SaveCachedTranslation(ctx context.Context, entry CachedTranslation) error {
	_, err := db.conn.ExecContext(ctx, `
		INSERT INTO docs_cache (content_hash, lang, tool_name, original_text, translated_text, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(content_hash, lang) DO UPDATE SET
			tool_name       = excluded.tool_name,
			original_text   = excluded.original_text,
			translated_text = excluded.translated_text,
			fetched_at      = excluded.fetched_at
	`, entry.ContentHash, entry.Lang, entry.ToolName, entry.OriginalText, entry.TranslatedText, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("store: guardar en docs_cache: %w", err)
	}

	return nil
}

// ListTools returns the local catalog without using a text search expression.
func (db *DB) ListTools(ctx context.Context) ([]Tool, error) {
	rows, err := db.conn.QueryContext(ctx, `SELECT name, version, description, category, homepage, origin FROM tools ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: listar herramientas: %w", err)
	}
	defer rows.Close()
	tools := []Tool{}
	for rows.Next() {
		var t Tool
		if err := rows.Scan(&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin); err != nil {
			return nil, err
		}
		t.sanitize()
		tools = append(tools, t)
	}
	return tools, rows.Err()
}

// sanitize limpia lo leído de la base: es un archivo local que puede no haber
// pasado por el saneo de la importación, y su texto llega a la terminal.
func (t *Tool) sanitize() {
	for _, field := range []*string{&t.Name, &t.Version, &t.Description, &t.Category, &t.Homepage, &t.Origin} {
		*field = textsafe.Sanitize(*field)
	}
}
