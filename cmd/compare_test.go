package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/huaritex/blackarch-cli/internal/capabilities"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func TestCompareCatalogAndLocalEvidence(t *testing.T) {
	seedCatalog(t)
	t.Setenv("PATH", t.TempDir())
	// Lookup should recognize a path without launching the candidate.
	if err := os.WriteFile(filepath.Join(os.Getenv("PATH"), "packetq"), []byte("not an executable program"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd, out := commandIO("")
	db, err := openOrCreateDB(cmd.Context())
	if err != nil {
		t.Fatal(err)
	}
	cards, err := capabilities.Load()
	if err != nil {
		t.Fatal(err)
	}
	err = db.UpsertTools(cmd.Context(), []store.Tool{
		{Name: "packetq", Version: cards["packetq"].Version},
		{Name: "pcapfix", Version: cards["pcapfix"].Version + "-new"},
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatalf("seed comparison catalog: %v, %v", err, closeErr)
	}
	previousJSON := jsonOutput
	t.Cleanup(func() { jsonOutput = previousJSON })
	jsonOutput = true
	if err := runCompare(cmd, []string{"pcapfix", "packetq", "nmap"}); err != nil {
		t.Fatal(err)
	}
	var result struct{ Tools []comparedTool }
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Tools) != 3 ||
		result.Tools[0].Tool.Name != "pcapfix" || result.Tools[0].Status != "stale" || !result.Tools[0].Local.Unknown ||
		result.Tools[1].Tool.Name != "packetq" || result.Tools[1].Status != "documented" || !result.Tools[1].Local.Installed ||
		result.Tools[2].Tool.Name != "nmap" || result.Tools[2].Status != "unknown" {
		t.Fatalf("unexpected comparison: %s", out)
	}
	for _, args := range [][]string{{"packetq", "unknown-tool"}, {"packetq", "packetq"}} {
		out.Reset()
		if err := runCompare(cmd, args); err == nil || out.Len() != 0 {
			t.Fatalf("expected error without partial output for %v: %v %s", args, err, out)
		}
	}
	jsonOutput = false
	if err := runCompare(cmd, []string{"pcapfix", "packetq"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "histórica") || !strings.Contains(out.String(), "json, csv, xml") {
		t.Fatalf("missing status or formats: %s", out)
	}
}

func TestCompareFitsNarrowTerminal(t *testing.T) {
	var out strings.Builder
	entry := comparedTool{
		Entry: capabilities.Entry{
			Tool: store.Tool{Name: "packetq", Version: "311.9ebf537", Category: "blackarch-networking",
				Homepage: "https://example.org/" + strings.Repeat("long-segment", 8)},
			Status: "unknown",
		},
		InstalledVersion: "311.9ebf537-2",
	}
	if err := renderComparison(&out, []comparedTool{entry, entry}, 60); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Versión instalada  311.9ebf537-2") {
		t.Fatalf("missing installed version: %s", out.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if lipgloss.Width(line) > 60 {
			t.Fatalf("line exceeds terminal width: %q", line)
		}
	}
}
