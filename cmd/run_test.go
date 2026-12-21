package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/runner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIRejectsJSONAndMissingTarget(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	oldJSON := jsonOutput
	t.Cleanup(func() { jsonOutput = oldJSON })
	jsonOutput = true
	if err := command.RunE(command, []string{"nmap-recon"}); err == nil {
		t.Fatal("interactive run accepted JSON")
	}
	jsonOutput = false
	if err := command.RunE(command, []string{"nmap-recon"}); err == nil {
		t.Fatal("missing engagement and target accepted")
	}
}

func TestRunDryRunIsReadOnlyAndJSON(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "Owner authorization"); err != nil {
		t.Fatal(err)
	}
	command, _, err := rootCmd.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	command.SetContext(context.Background())
	out := &bytes.Buffer{}
	command.SetOut(out)
	old := jsonOutput
	jsonOutput = true
	for name, value := range map[string]string{"dry-run": "true", "engagement": dir, "target": "192.0.2.1"} {
		if err := command.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		jsonOutput = old
		command.SetOut(nil)
		for name, value := range map[string]string{"dry-run": "false", "engagement": "", "target": ""} {
			_ = command.Flags().Set(name, value)
		}
	})
	for _, slug := range []string{"nmap-recon", "nmap-discovery", "nmap-web"} {
		out.Reset()
		if err := command.RunE(command, []string{slug}); err != nil {
			t.Fatal(err)
		}
		var plan struct {
			RunID string `json:"run_id"`
			Steps []any  `json:"steps"`
		}
		if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan.RunID != "<run-id>" || len(plan.Steps) == 0 {
			t.Fatalf("invalid plan: %s %v", out.String(), err)
		}

	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 {
		t.Fatal("dry run wrote files", files, err)
	}
	artifacts, err := os.ReadDir(filepath.Join(dir, "artifacts"))
	if err != nil || len(artifacts) != 0 {
		t.Fatal("dry run wrote artifacts", artifacts, err)
	}
	if err := command.Flags().Set("target", "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := command.RunE(command, []string{"nmap-web"}); err == nil || out.Len() != 0 {
		t.Fatal("out-of-scope preview accepted")
	}
}

func TestWriteImportOutcomesSanitizesAndFailsOnError(t *testing.T) {
	out := &bytes.Buffer{}
	err := writeImportOutcomes(out, []runner.ImportOutcome{
		{Artifact: "artifacts/a-01.xml", Imported: true, ScanID: "0123456789ab"},
		{Artifact: "artifacts/a-02.xml", Error: "importar XML: \x1b]52;c;ZXZpbA==\x07 malo"},
	})
	if err == nil {
		t.Fatal("failed import returned success")
	}
	text := out.String()
	if !strings.Contains(text, "artifacts/a-01.xml: importado (escaneo 0123456789ab)") || !strings.Contains(text, "error:") {
		t.Fatal(text)
	}
	if strings.ContainsRune(text, '\x1b') || strings.Contains(text, "ZXZpbA") {
		t.Fatalf("unsanitized terminal sequence: %q", text)
	}
	out.Reset()
	if err := writeImportOutcomes(out, []runner.ImportOutcome{{Artifact: "x.xml", Imported: true, ScanID: "abc"}}); err != nil {
		t.Fatal(err)
	}
}

func TestRunNoImportFlagAndDryRunNeverImport(t *testing.T) {
	command, _, err := rootCmd.Find([]string{"run"})
	if err != nil {
		t.Fatal(err)
	}
	if command.Flags().Lookup("no-import") == nil || !strings.Contains(command.Long, "--no-import") {
		t.Fatal("--no-import missing from flags or help")
	}
	dir := filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "Owner authorization"); err != nil {
		t.Fatal(err)
	}
	old := jsonOutput
	jsonOutput = true
	command.SetContext(context.Background())
	out := &bytes.Buffer{}
	command.SetOut(out)
	t.Cleanup(func() {
		jsonOutput = old
		command.SetOut(nil)
		for name, value := range map[string]string{"dry-run": "false", "no-import": "false", "engagement": "", "target": ""} {
			_ = command.Flags().Set(name, value)
		}
	})
	for name, value := range map[string]string{"dry-run": "true", "no-import": "true", "engagement": dir, "target": "192.0.2.1"} {
		if err := command.Flags().Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := command.RunE(command, []string{"nmap-recon"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evidence")); !os.IsNotExist(err) {
		t.Fatal("dry run created evidence", err)
	}
}
