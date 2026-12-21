package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestFailedFirstSyncIsNotSynced(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	db, err := openOrCreateDB(context.Background()) // update abrió la base y la sync falló
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := openExistingDB(context.Background()); !errors.Is(err, errCatalogNotSynced) {
		t.Fatalf("err=%v", err)
	}
	c, _ := commandIO("")
	if err := runSearch(c, []string{"nmap"}); !errors.Is(err, errCatalogNotSynced) {
		t.Fatalf("search err=%v", err)
	}
}

func TestDBPrivacyHardeningExistingInstall(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := filepath.Join(cfg, "blackarch-cli")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, dbFileName)
	pre, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	seedErr := pre.UpsertTools(context.Background(), []store.Tool{{Name: "nmap", Category: "scanner"}})
	if closeErr := pre.Close(); seedErr != nil || closeErr != nil {
		t.Fatalf("preparar catálogo: %v; cerrar: %v", seedErr, closeErr)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := openExistingDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	for p, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", p, fi.Mode().Perm(), err)
		}
	}
}

func TestOpenOrCreateDBPrivate(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	db, err := openOrCreateDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	dir := filepath.Join(cfg, "blackarch-cli")
	for p, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, dbFileName): 0o600} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", p, fi.Mode().Perm(), err)
		}
	}
}

func TestEnsurePrivateDirRejectsSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(link); err == nil {
		t.Fatal("symlink dir accepted")
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o755 {
		t.Fatalf("target chmodded: %v", fi.Mode().Perm())
	}
	if err := ensurePrivateDir(filepath.Join(base, "new")); err != nil {
		t.Fatal(err)
	}
}

func TestCloseDBPropagatesError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.db")
	db, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	// Un -journal symlink hace fallar hardenFiles dentro de Close.
	if err := os.Symlink("/etc/hostname", path+"-journal"); err != nil {
		t.Fatal(err)
	}
	var got error
	closeDB(db, &got)
	if got == nil {
		t.Fatal("Close error swallowed")
	}
}
