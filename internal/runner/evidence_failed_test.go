package runner

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// Meridian #4: un XML roto no puede quedar solo como step_completed.
func TestRunAuditsInvalidEvidence(t *testing.T) {
	for name, noImport := range map[string]bool{"import": false, "no-import": true} {
		t.Run(name, func(t *testing.T) {
			dir := fixture(t)
			fake := &scriptedExecutor{steps: []scriptedStep{{xml: "<nmaprun>"}, {xml: validNmapXML("beta")}}}
			var stderr bytes.Buffer
			result, err := (Runner{Executor: fake, NoImport: noImport}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			var statuses []string
			for _, e := range events(t, dir) {
				statuses = append(statuses, e.Status)
				if e.Status == "evidence_failed" && (e.Step != 1 || e.Error == "" || e.Artifact != result.Artifacts[0]) {
					t.Fatalf("evento: %+v", e)
				}
			}
			want := "started step_started step_completed evidence_failed step_started step_completed completed"
			if got := strings.Join(statuses, " "); got != want {
				t.Fatalf("estados = %s", got)
			}
			if noImport && !strings.Contains(stderr.String(), result.Artifacts[0]) {
				t.Fatalf("sin aviso: %q", stderr.String())
			}
		})
	}
}
