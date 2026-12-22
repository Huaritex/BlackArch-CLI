package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/spf13/cobra"
)

func tamperedEngagement(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "engagement")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}}, "lab"); err != nil {
		t.Fatal(err)
	}
	broken := `{"seq":1,"prev":"0000000000000000000000000000000000000000000000000000000000000000","status":"started"}` + "\n" +
		`{"seq":2,"prev":"alterado","status":"completed"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.jsonl"), []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func engagementCommand(t *testing.T, dir string, ignore bool) (*cobra.Command, func() string, func() string) {
	t.Helper()
	c, out := commandIO("")
	errOut := &bytes.Buffer{}
	c.SetErr(errOut)
	c.Flags().String("engagement", dir, "")
	c.Flags().String("before", "", "")
	c.Flags().String("after", "", "")
	c.Flags().Bool("include-pcap", false, "")
	c.Flags().Bool("include-provenance", false, "")
	c.Flags().String("output", "", "")
	c.Flags().Bool("ignore-audit", ignore, "")
	return c, out.String, errOut.String
}

func TestReportAndListRefuseBrokenAudit(t *testing.T) {
	dir := tamperedEngagement(t)
	for name, run := range map[string]func(*cobra.Command, []string) error{"report": runReport, "findings list": runFindingsList} {
		c, out, _ := engagementCommand(t, dir, false)
		if err := run(c, nil); err == nil {
			t.Errorf("%s: auditoría rota aceptada", name)
		}
		if out() != "" {
			t.Errorf("%s: imprimió resultados: %q", name, out())
		}
	}
}

func TestIgnoreAuditStampsTheWarning(t *testing.T) {
	dir := tamperedEngagement(t)
	for name, run := range map[string]func(*cobra.Command, []string) error{"report": runReport, "findings list": runFindingsList} {
		for _, asJSON := range []bool{false, true} {
			jsonOutput = asJSON
			t.Cleanup(func() { jsonOutput = false })
			c, out, errOut := engagementCommand(t, dir, true)
			if err := run(c, nil); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !strings.Contains(errOut(), "NO es íntegra") {
				t.Errorf("%s json=%v: sin aviso en stderr", name, asJSON)
			}
			// La tabla de findings list deja el aviso en stderr.
			if (asJSON || name == "report") && !strings.Contains(out(), "NO es íntegra") {
				t.Errorf("%s json=%v: la salida no lleva el aviso: %q", name, asJSON, out())
			}
		}
	}
}
