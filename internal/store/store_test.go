package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()

	db, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("Open() error inesperado: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close() error inesperado: %v", err)
		}
	})

	return db
}

func TestUpsertToolsInsertsAndUpdates(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	tools := []Tool{
		{Name: "nmap", Version: "7.94-1", Description: "Network exploration tool", Category: "scanner", Homepage: "https://nmap.org"},
		{Name: "sqlmap", Version: "1.7.2-1", Description: "Automatic SQL injection tool", Category: "exploitation", Homepage: "https://sqlmap.org"},
	}

	if err := db.UpsertTools(ctx, tools); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}

	var count int
	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools`).Scan(&count); err != nil {
		t.Fatalf("consultar tools: %v", err)
	}
	if count != 2 {
		t.Fatalf("count de tools = %d, se esperaban 2", count)
	}

	var scannerCount int
	if err := db.conn.QueryRowContext(ctx, `SELECT tool_count FROM categories WHERE name = 'scanner'`).Scan(&scannerCount); err != nil {
		t.Fatalf("consultar categories: %v", err)
	}
	if scannerCount != 1 {
		t.Fatalf("tool_count de scanner = %d, se esperaba 1", scannerCount)
	}

	// Reinsertar con un cambio debe actualizar en lugar de duplicar.
	updated := []Tool{
		{Name: "nmap", Version: "7.95-1", Description: "Network exploration tool and security scanner", Category: "scanner", Homepage: "https://nmap.org"},
	}
	if err := db.UpsertTools(ctx, updated); err != nil {
		t.Fatalf("UpsertTools() (update) error inesperado: %v", err)
	}

	if err := db.conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM tools`).Scan(&count); err != nil {
		t.Fatalf("consultar tools tras update: %v", err)
	}
	if count != 2 {
		t.Fatalf("count de tools tras update = %d, se esperaban 2 (no debe duplicar)", count)
	}

	var version string
	if err := db.conn.QueryRowContext(ctx, `SELECT version FROM tools WHERE name = 'nmap'`).Scan(&version); err != nil {
		t.Fatalf("consultar version de nmap: %v", err)
	}
	if version != "7.95-1" {
		t.Fatalf("version de nmap = %q, se esperaba %q", version, "7.95-1")
	}
}

func TestToolsFTSSearch(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	tools := []Tool{
		{Name: "nmap", Version: "7.94-1", Description: "Network exploration tool and security scanner", Category: "scanner", Homepage: "https://nmap.org"},
		{Name: "sqlmap", Version: "1.7.2-1", Description: "Automatic SQL injection and database takeover tool", Category: "exploitation", Homepage: "https://sqlmap.org"},
	}
	if err := db.UpsertTools(ctx, tools); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}

	rows, err := db.conn.QueryContext(ctx, `SELECT name FROM tools_fts WHERE tools_fts MATCH 'injection'`)
	if err != nil {
		t.Fatalf("buscar en tools_fts: %v", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("escanear resultado de búsqueda: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterar resultados de búsqueda: %v", err)
	}

	if len(names) != 1 || names[0] != "sqlmap" {
		t.Fatalf("búsqueda FTS de 'injection' = %v, se esperaba [sqlmap]", names)
	}
}

// TestSearchAnyUsesORSemantics verifica que SearchAny devuelva una
// herramienta que solo matchea uno de los términos (a diferencia de Search,
// que exige que todos los términos aparezcan), y que respete el límite.
func TestSearchAnyUsesORSemantics(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	tools := []Tool{
		{Name: "aircrack-ng", Version: "1.7-1", Description: "A key cracker for 802.11b wireless networks", Category: "wireless", Homepage: "https://aircrack-ng.org"},
		{Name: "nmap", Version: "7.94-1", Description: "Network exploration tool and security scanner", Category: "scanner", Homepage: "https://nmap.org"},
		{Name: "sqlmap", Version: "1.7.2-1", Description: "Automatic SQL injection and database takeover tool", Category: "exploitation", Homepage: "https://sqlmap.org"},
	}
	if err := db.UpsertTools(ctx, tools); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}

	got, err := db.SearchAny(ctx, []string{"wireless", "injection"}, "", 10)
	if err != nil {
		t.Fatalf("SearchAny() error inesperado: %v", err)
	}

	var names []string
	for _, tool := range got {
		names = append(names, tool.Name)
	}
	if len(names) != 2 {
		t.Fatalf("SearchAny() devolvió %v, se esperaban 2 resultados (aircrack-ng y sqlmap)", names)
	}
	for _, want := range []string{"aircrack-ng", "sqlmap"} {
		found := false
		for _, name := range names {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("SearchAny() = %v, se esperaba que incluyera %q", names, want)
		}
	}

	limited, err := db.SearchAny(ctx, []string{"wireless", "injection"}, "", 1)
	if err != nil {
		t.Fatalf("SearchAny() (limit) error inesperado: %v", err)
	}
	if len(limited) != 1 {
		t.Fatalf("SearchAny() con limit=1 devolvió %d resultados, se esperaba 1", len(limited))
	}
}

// TestSearchAnyEmptyTermsReturnsNil evita ejecutar un MATCH vacío contra
// FTS5, que sería una expresión inválida.
func TestSearchAnyEmptyTermsReturnsNil(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	got, err := db.SearchAny(ctx, nil, "", 10)
	if err != nil {
		t.Fatalf("SearchAny() con terms vacío no debería fallar: %v", err)
	}
	if got != nil {
		t.Fatalf("SearchAny() con terms vacío = %v, se esperaba nil", got)
	}
}

func TestAIGeneratedDocRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	const hash = "deadbeef"

	if _, ok, err := db.GetAIGeneratedDoc(ctx, hash); err != nil {
		t.Fatalf("GetAIGeneratedDoc() error inesperado antes de guardar: %v", err)
	} else if ok {
		t.Fatal("GetAIGeneratedDoc() no debería tener hit antes de guardar nada")
	}

	if err := db.SaveAIGeneratedDoc(ctx, CachedDoc{
		ContentHash: hash,
		ToolName:    "mytool",
		Content:     "## Manual\n\n...\n\n## Ejemplo de uso\n\n```bash\nmytool --scan target\n```",
	}); err != nil {
		t.Fatalf("SaveAIGeneratedDoc() error inesperado: %v", err)
	}

	content, ok, err := db.GetAIGeneratedDoc(ctx, hash)
	if err != nil {
		t.Fatalf("GetAIGeneratedDoc() error inesperado: %v", err)
	}
	if !ok {
		t.Fatal("GetAIGeneratedDoc() debería tener hit tras guardar")
	}
	if !strings.Contains(content, "mytool --scan target") {
		t.Errorf("content = %q, se esperaba que incluyera el ejemplo guardado", content)
	}

	// Guardar de nuevo con el mismo hash debe reemplazar, no duplicar ni
	// entrar en conflicto de clave primaria.
	if err := db.SaveAIGeneratedDoc(ctx, CachedDoc{
		ContentHash: hash,
		ToolName:    "mytool",
		Content:     "contenido regenerado",
	}); err != nil {
		t.Fatalf("SaveAIGeneratedDoc() (reemplazo) error inesperado: %v", err)
	}
	content, _, err = db.GetAIGeneratedDoc(ctx, hash)
	if err != nil {
		t.Fatalf("GetAIGeneratedDoc() error inesperado tras reemplazo: %v", err)
	}
	if content != "contenido regenerado" {
		t.Errorf("content tras reemplazo = %q, se esperaba %q", content, "contenido regenerado")
	}
}

// TestAIGeneratedDocDoesNotMatchTranslationRow verifica que una fila de
// traducción "normal" (source_type en blanco) que por casualidad comparta
// content_hash con una entrada de IA no se confunda con ella: el filtro por
// source_type en GetAIGeneratedDoc debe excluirla.
func TestAIGeneratedDocDoesNotMatchTranslationRow(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	const hash = "shared-hash-collision-test"

	if err := db.SaveCachedTranslation(ctx, CachedTranslation{
		ContentHash:    hash,
		OriginalText:   "hello",
		TranslatedText: "hola",
		Lang:           "es",
	}); err != nil {
		t.Fatalf("SaveCachedTranslation() error inesperado: %v", err)
	}

	if _, ok, err := db.GetAIGeneratedDoc(ctx, hash); err != nil {
		t.Fatalf("GetAIGeneratedDoc() error inesperado: %v", err)
	} else if ok {
		t.Fatal("GetAIGeneratedDoc() no debería confundir una fila de traducción con una generada por IA")
	}
}

// TestMigrateIsIdempotentForSourceType asegura que aplicar el esquema dos
// veces (como si Open se llamara sobre una base ya migrada) no falle al
// intentar re-agregar la columna source_type.
func TestMigrateIsIdempotentForSourceType(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	if err := db.migrate(ctx); err != nil {
		t.Fatalf("migrate() debería ser idempotente, error: %v", err)
	}
}

func TestMigrateAddsToolsOriginToOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`CREATE TABLE tools (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, version TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL, homepage TEXT NOT NULL, updated_at TIMESTAMP NOT NULL);
INSERT INTO tools (name, version, description, category, homepage, updated_at) VALUES ('viejo','1','d','c','h','2026-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.GetTool(context.Background(), "viejo")
	if err != nil || got.Origin != OriginBlackArch {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}
