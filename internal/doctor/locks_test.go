package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorReportsOrphanLocksWithoutRemovingThem(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	for _, relative := range []string{".run.lock", filepath.Join("evidence", ".import.lock")} {
		cfg := fixture(t)
		path := filepath.Join(cfg.EvidenceDir, relative)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, path, `{"pid":1073741824,"host":"`+host+`","started_at":"2026-12-22T10:00:00Z"}`)
		c := findCheck(t, run(t, cfg), "Bloqueos")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "huérfano") || !strings.Contains(c.Detail, path) {
			t.Errorf("%s: %+v", relative, c)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("doctor borró el lock: %v", err)
		}
	}
	cfg := fixture(t)
	mustWrite(t, filepath.Join(cfg.EvidenceDir, ".run.lock"), "")
	if c := findCheck(t, run(t, cfg), "Bloqueos"); c.Status != StatusWarn || strings.Contains(c.Detail, "huérfano") {
		t.Errorf("lock ilegible: %+v", c)
	}
	if c := findCheck(t, run(t, fixture(t)), "Bloqueos"); c.Status != StatusOK {
		t.Errorf("sin locks: %+v", c)
	}
}
