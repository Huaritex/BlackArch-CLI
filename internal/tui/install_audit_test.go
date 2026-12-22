package tui

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/install"
)

// Ningún test de la TUI escribe en la configuración real del usuario.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "blackarch-tui-test-")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("XDG_CONFIG_HOME", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func fakeInstallPath(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"pacman", "sudo"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func TestTUIInstallIsRecordedWhenItRuns(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fakeInstallPath(t)
	path, err := install.AuditPath()
	if err != nil {
		t.Fatal(err)
	}
	cmd := startInstallCmd(context.Background(), []string{"nmap"})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("se registró antes de ejecutar")
	}
	if msg, failed := cmd().(installDoneMsg); failed {
		t.Fatalf("no se entregó la terminal: %v", msg.err)
	}
	_, lines, err := auditlog.Read(path)
	if err != nil || len(lines) != 1 {
		t.Fatalf("registro: %d líneas, %v", len(lines), err)
	}
	var record install.AuditRecord
	if err := json.Unmarshal(lines[0], &record); err != nil {
		t.Fatal(err)
	}
	if record.Source != "tui" || record.Status != "started" || record.Confirmation != "interactive" {
		t.Fatalf("%+v", record)
	}
}

func TestTUIInstallStopsWhenItCannotRecord(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	fakeInstallPath(t)
	path, err := install.AuditPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("no es json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	msg, ok := startInstallCmd(context.Background(), []string{"nmap"})().(installDoneMsg)
	if !ok || msg.err == nil {
		t.Fatal("instalación sin registro posible")
	}
}
