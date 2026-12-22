package lockfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const deadPID = 1 << 30 // por encima de pid_max

func TestStates(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		info Info
		want State
	}{
		"este proceso":    {Info{PID: os.Getpid(), Host: host}, Alive},
		"PID muerto":      {Info{PID: deadPID, Host: host}, Orphan},
		"otro host":       {Info{PID: deadPID, Host: host + "-otro"}, Unknown},
		"sin PID":         {Info{Host: host}, Unknown},
		"PID negativo":    {Info{PID: -1, Host: host}, Unknown},
		"proceso de root": {Info{PID: 1, Host: host}, Alive},
	} {
		if got := tc.info.State(); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestCreateReadAndBusy(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := Create(root, ".x.lock"); err != nil {
		t.Fatal(err)
	}
	info, err := Read(root, ".x.lock")
	if err != nil || info.PID != os.Getpid() || info.Host == "" || info.StartedAt.IsZero() {
		t.Fatalf("%+v %v", info, err)
	}
	if err := Create(root, ".x.lock"); !os.IsExist(err) {
		t.Fatalf("segundo Create: %v", err)
	}
	if got := Describe(root, ".x.lock"); !strings.Contains(got, "PID ") || !strings.Contains(got, info.Host) {
		t.Fatalf("descripción %q", got)
	}
}

func TestLegacyEmptyAndHostileLocksAreUnknown(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, content := range map[string]string{"empty": "", "partial": `{"pid":`, "huge": strings.Repeat("x", 1<<16)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(root, name); err == nil {
			t.Errorf("%s: se esperaba error", name)
		}
		if got := Describe(root, name); !strings.Contains(got, "desconocido") {
			t.Errorf("%s: %q", name, got)
		}
	}
	if err := os.Symlink("empty", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(root, "link"); err == nil {
		t.Error("se siguió un symlink")
	}
}
