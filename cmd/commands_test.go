package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/spf13/cobra"
)

func seedCatalog(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	db, e := openOrCreateDB(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if e = db.UpsertTools(context.Background(), []store.Tool{{Name: "nmap", Description: "network scanner", Category: "scanner", Version: "1"}}); e != nil {
		t.Fatal(e)
	}
}
func commandIO(input string) (*cobra.Command, *bytes.Buffer) {
	out := &bytes.Buffer{}
	c := &cobra.Command{}
	c.SetContext(context.Background())
	c.SetOut(out)
	c.SetErr(&bytes.Buffer{})
	c.SetIn(strings.NewReader(input))
	return c, out
}
func TestQueriesJSON(t *testing.T) {
	seedCatalog(t)
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = false })
	for _, tc := range []struct {
		name string
		run  func(*cobra.Command, []string) error
		args []string
	}{{"search", runSearch, []string{"nmap"}}, {"empty", runSearch, []string{"nonexistent"}}, {"categories", runCategories, nil}, {"favorites", runFavorites, nil}, {"playbooks", runPlaybooks, nil}, {"playbook", runPlaybooks, []string{"network-scan"}}} {
		t.Run(tc.name, func(t *testing.T) {
			c, out := commandIO("")
			if e := tc.run(c, tc.args); e != nil {
				t.Fatal(e)
			}
			if !json.Valid(out.Bytes()) || strings.Contains(out.String(), "\x1b") {
				t.Fatalf("invalid JSON %q", out.String())
			}
			if tc.name == "empty" {
				var got struct {
					Results     []any `json:"results"`
					Suggestions []any `json:"suggestions"`
				}
				if err := json.Unmarshal(out.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Results == nil || len(got.Results) != 0 || got.Suggestions == nil {
					t.Fatalf("search vacío: %s", out.String())
				}
			}
		})
	}
}
func TestMissingCatalogIsError(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	c, _ := commandIO("")
	if e := runSearch(c, []string{"nmap"}); e == nil {
		t.Fatal("missing catalog succeeded")
	}
}
func TestInstallConfirmation(t *testing.T) {
	seedCatalog(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "called")
	t.Setenv("MARKER", marker)
	t.Setenv("PATH", dir)
	for name, body := range map[string]string{"sudo": "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$MARKER\"\nIFS= read -r answer\nprintf '%s\\n' \"$answer\" >> \"$MARKER\"\n", "pacman": "#!/bin/sh\nexit 0\n"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(body), 0700); e != nil {
			t.Fatal(e)
		}
	}
	useFakeTTY(t, "")
	c, _ := commandIO("n\n")
	if e := runInstall(c, []string{"nmap"}); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(marker); !os.IsNotExist(e) {
		t.Fatal("executed after denial")
	}
	useFakeTTY(t, "respuesta-en-la-terminal\n")
	c, _ = commandIO("y\nno-debe-llegar\n")
	if e := runInstall(c, []string{"nmap"}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(marker)
	if e != nil {
		t.Fatal(e)
	}
	if string(b) != "pacman\n-S\n--\nnmap\nrespuesta-en-la-terminal\n" {
		t.Fatalf("args/input %q", b)
	}
	useFakeTTY(t, "")
	c, _ = commandIO("")
	if e := runInstall(c, []string{"nmap"}); e == nil {
		t.Fatal("EOF accepted")
	}
}
func TestInteractiveJSONRejected(t *testing.T) {
	jsonOutput = true
	defer func() { jsonOutput = false }()
	c, _ := commandIO("y\n")
	if e := runInstall(c, []string{"nmap"}); e == nil {
		t.Fatal("install JSON")
	}
	if e := runBrowse(c, nil); e == nil {
		t.Fatal("browse JSON")
	}
}
func TestStatusWithoutCatalog(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", t.TempDir())
	jsonOutput = true
	defer func() { jsonOutput = false }()
	c, out := commandIO("")
	if e := runStatus(c, []string{"network-scan"}); e != nil {
		t.Fatal(e)
	}
	if !json.Valid(out.Bytes()) {
		t.Fatal(out.String())
	}
}

func TestStatusPlaybookNoCatalogCompact(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	c, out := commandIO("")
	if e := runStatus(c, []string{"nmap-web"}); e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(out.String(), "NMAP-WEB\n") || strings.Count(out.String(), "\n") > 12 {
		t.Fatal(out.String())
	}
}

func TestStatusFlagsExclusive(t *testing.T) {
	statusAll, statusSummary = true, true
	t.Cleanup(func() { statusAll, statusSummary = false, false })
	c, _ := commandIO("")
	if e := runStatus(c, nil); e == nil {
		t.Fatal("exclusive flags accepted")
	}
}

func TestStatusSummaryJSONKeepsSchema(t *testing.T) {
	seedCatalog(t)
	jsonOutput, statusSummary = true, true
	t.Cleanup(func() { jsonOutput, statusSummary = false, false })
	c, out := commandIO("")
	if e := runStatus(c, nil); e != nil {
		t.Fatal(e)
	}
	var got map[string]any
	if e := json.Unmarshal(out.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"tools", "missing_by_playbook", "interfaces", "monitor_support", "warnings", "summary"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing key %s", k)
		}
	}
	if len(got["tools"].([]any)) != 0 {
		t.Fatal("summary kept tools")
	}
}
