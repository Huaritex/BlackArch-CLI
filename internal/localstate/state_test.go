package localstate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/playbook"
)

func TestInventory(t *testing.T) {
	books := []playbook.Playbook{{Slug: "scan", Steps: []playbook.Step{{Tool: "nmap"}, {Tool: "other"}}}}
	s := Inventory([]string{"nmap"}, books, []string{"nmap"}, true, func(n string) (string, error) {
		if n == "nmap" {
			t.Fatal("must use packages for nmap")
		}
		return "", fmt.Errorf("missing")
	})
	if len(s.Tools) != 2 || len(s.Missing["scan"]) != 1 || s.Missing["scan"][0] != "other" {
		t.Fatalf("%+v", s)
	}
	s = Inventory(nil, books, nil, false, func(n string) (string, error) {
		if n == "nmap" {
			return "/bin/nmap", nil
		}
		return "", fmt.Errorf("missing")
	})
	if !s.Tools[0].Installed {
		t.Fatal(s)
	}
}
func TestMonitorModes(t *testing.T) {
	if !MonitorSupported("Supported interface modes:\n * managed\n * monitor\nBand 1:") {
		t.Fatal("missing monitor")
	}
	if MonitorSupported("Supported interface modes:\n * managed\nOther:\n * monitor") {
		t.Fatal("false positive")
	}
}

func TestMissingDeduplicatesRepeatedSteps(t *testing.T) {
	books := []playbook.Playbook{{Slug: "nmap-recon", Steps: []playbook.Step{{Tool: "nmap"}, {Tool: "nmap"}}}}
	s := Inventory(nil, books, nil, true, nil)
	if len(s.Missing["nmap-recon"]) != 1 {
		t.Fatal(s.Missing)
	}
}

type fakePM struct {
	pkgs []string
	err  error
}

func (f fakePM) Installed(context.Context) ([]string, error) { return f.pkgs, f.err }

func TestPlaybookStatusStates(t *testing.T) {
	book := playbook.Playbook{Slug: "x", Steps: []playbook.Step{{Tool: "nmap"}, {Tool: "nmap"}, {Tool: "gone-in-cat"}, {Tool: "nowhere-zzz"}}}
	t.Setenv("PATH", t.TempDir())
	got, err := PlaybookStatus(context.Background(), book, fakePM{pkgs: []string{"nmap"}}, map[string]bool{"gone-in-cat": true})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{StateInstalled, StateMissing, StateMissingNoCatalog}
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	for i, w := range want {
		if got[i].State != w {
			t.Fatalf("%d: %+v want %s", i, got[i], w)
		}
	}
	if got[0].Source != "package" {
		t.Fatal(got[0])
	}
	// Catalog unavailable: absent tools are unknown, installed stay installed.
	got, _ = PlaybookStatus(context.Background(), book, fakePM{pkgs: []string{"nmap"}}, nil)
	if got[0].State != StateInstalled || got[1].State != StateUnknown {
		t.Fatalf("%+v", got)
	}
}

func TestInstalledOutsidePackagesUsesPath(t *testing.T) {
	books := []playbook.Playbook{{Slug: "s", Steps: []playbook.Step{{Tool: "nmap"}}}}
	s := Inventory(nil, books, []string{}, true, func(string) (string, error) { return "/usr/bin/nmap", nil })
	if !s.Tools[0].Installed || s.Tools[0].Source != "executable" || s.Tools[0].Path != "/usr/bin/nmap" || len(s.Missing["s"]) != 0 {
		t.Fatalf("%+v", s)
	}
	if s.Summary.Installed != 1 || s.Summary.Total != 1 {
		t.Fatal(s.Summary)
	}
}

func TestFilter(t *testing.T) {
	s := Snapshot{Tools: []Tool{{Name: "a", Installed: true}, {Name: "b"}}}
	if n := len(s.Filter(FilterInstalled).Tools); n != 1 {
		t.Fatal(n)
	}
	if n := len(s.Filter(FilterMissing).Tools); n != 1 {
		t.Fatal(n)
	}
	if n := len(s.Filter(FilterSummary).Tools); n != 0 {
		t.Fatal(n)
	}
	if n := len(s.Filter(FilterAll).Tools); n != 2 {
		t.Fatal(n)
	}
}

func TestPlaybookStatusPacmanFailureIsUnknownNotMissing(t *testing.T) {
	book := playbook.Playbook{Slug: "x", Steps: []playbook.Step{{Tool: "found-in-path"}, {Tool: "nowhere-zzz"}}}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "found-in-path"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	got, warnings, err := PlaybookStatusWithWarnings(context.Background(), book, fakePM{err: errors.New("pacman roto")}, map[string]bool{"nowhere-zzz": true})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].State != StateInstalled || got[1].State != StateUnknown {
		t.Fatalf("%+v", got)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "pacman roto") {
		t.Fatalf("warnings = %v", warnings)
	}
	// Con pacman sano, la misma herramienta sí es "missing".
	got, warnings, _ = PlaybookStatusWithWarnings(context.Background(), book, fakePM{}, map[string]bool{"nowhere-zzz": true})
	if got[1].State != StateMissing || len(warnings) != 0 {
		t.Fatalf("%+v %v", got, warnings)
	}
}

func TestInventoryUnknownWhenPackagesUnavailable(t *testing.T) {
	books := []playbook.Playbook{{Slug: "s", Steps: []playbook.Step{{Tool: "a"}}}}
	s := Inventory(nil, books, nil, false, func(string) (string, error) { return "", errors.New("no") })
	if !s.Tools[0].Unknown || s.Summary.Unknown != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestDetectIWNotResolvedFromPATH(t *testing.T) {
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "ran")
	if err := os.WriteFile(filepath.Join(dir, "iw"), []byte("#!/bin/sh\ntouch "+sentinel+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	old := iwCandidates
	iwCandidates = []string{"/nonexistent/iw"}
	defer func() { iwCandidates = old }()
	if _, err := Detect(context.Background(), nil, nil, fakePM{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("Detect ejecutó un iw tomado de PATH")
	}
}
