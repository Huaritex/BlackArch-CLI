package store

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReplaceCatalogAtomicAndStale(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if ok, _ := db.IsSynced(ctx); ok {
		t.Fatal("empty db must not be synced")
	}
	if err := db.ReplaceCatalog(ctx, nil); err == nil {
		t.Fatal("empty catalog accepted")
	}
	first := []Tool{{Name: "a", Category: "x"}, {Name: "b", Category: "y"}, {Name: "c"}}
	if err := db.ReplaceCatalog(ctx, first); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.IsSynced(ctx); !ok || err != nil {
		t.Fatalf("synced=%v err=%v", ok, err)
	}
	if n, _ := db.CountUncategorized(ctx); n != 1 {
		t.Fatalf("uncategorized=%d", n)
	}
	if err := db.ReplaceCatalog(ctx, []Tool{{Name: "a", Category: "x"}}); err != nil {
		t.Fatal(err)
	}
	tools, cats, _ := db.Stats(ctx)
	if tools != 1 || cats != 1 {
		t.Fatalf("tools=%d cats=%d", tools, cats)
	}
	// Fallo a mitad: el nombre vacío no viola NOT NULL, así que se fuerza
	// un error con contexto cancelado y se verifica que nada cambió.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := db.ReplaceCatalog(cctx, []Tool{{Name: "z", Category: "q"}}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := db.GetTool(ctx, "a"); err != nil {
		t.Fatalf("previous catalog lost: %v", err)
	}
}

func TestLegacyDBWithRowsIsSynced(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.UpsertTools(ctx, []Tool{{Name: "nmap", Category: "scanner"}}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.IsSynced(ctx); !ok {
		t.Fatal("legacy db with rows (no marker) must be synced")
	}
}

func TestOpenFilePermissions(t *testing.T) {
	ctx := context.Background()
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "c.db")
	// Instalación previa con 0644.
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.conn.ExecContext(ctx, `PRAGMA journal_mode=WAL`); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertTools(ctx, []Tool{{Name: "a"}}); err != nil {
		t.Fatal(err)
	}
	if err := hardenFiles(path); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		fi, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatalf("%s: %v", suffix, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%q mode=%v", suffix, fi.Mode().Perm())
		}
	}
	db.Close()
}

func TestHasSyncMarker(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.UpsertTools(ctx, []Tool{{Name: "a", Category: "x"}}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.IsSynced(ctx); !ok {
		t.Fatal("legacy must stay synced")
	}
	if m, err := db.HasSyncMarker(ctx); err != nil || m {
		t.Fatalf("marker=%v %v", m, err)
	}
	if err := db.ReplaceCatalog(ctx, []Tool{{Name: "a", Category: "x"}}); err != nil {
		t.Fatal(err)
	}
	if m, _ := db.HasSyncMarker(ctx); !m {
		t.Fatal("marker missing after ReplaceCatalog")
	}
}

func TestOpenRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "c.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), link); err == nil {
		t.Fatal("symlink db accepted")
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Fatalf("victim chmodded: %v", fi.Mode())
	}
}

func TestStarterCatalogIsOnlyForEmptyDatabase(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := db.SeedCatalog(ctx, []Tool{{Name: "starter", Category: "test"}}); err != nil {
		t.Fatal(err)
	}
	if starter, err := db.IsStarterCatalog(ctx); err != nil || !starter {
		t.Fatalf("starter marker: %v, %v", starter, err)
	}
	if err := db.SeedCatalog(ctx, []Tool{{Name: "replacement", Category: "test"}}); err == nil {
		t.Fatal("starter unexpectedly replaced an existing catalogue")
	}
	if _, err := db.GetTool(ctx, "starter"); err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceCatalog(ctx, []Tool{{Name: "remote", Category: "test"}}); err != nil {
		t.Fatal(err)
	}
	if starter, err := db.IsStarterCatalog(ctx); err != nil || starter {
		t.Fatalf("remote data retained a starter marker: %v, %v", starter, err)
	}
}
