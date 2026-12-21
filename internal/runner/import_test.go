package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/findings"
)

// scriptedStep is one fake nmap invocation: XML written to its -oX path and its exit error.
type scriptedStep struct {
	xml string
	err error
}

type scriptedExecutor struct {
	steps []scriptedStep
	calls int
}

func (s *scriptedExecutor) Run(_ context.Context, _ string, args []string, _ string, _, _ io.Writer) error {
	step := s.steps[s.calls]
	s.calls++
	for index, arg := range args {
		if arg == "-oX" {
			if err := os.WriteFile(args[index+1], []byte(step.xml), 0600); err != nil {
				return err
			}
		}
	}
	return step.err
}

// validNmapXML is in scope for the fixture (192.0.2.0/24). product varies the
// content so two steps produce two distinct evidence records.
func validNmapXML(product string) string {
	return `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="` + product + `" version="1"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`
}

func evidenceCount(t *testing.T, dir string) int {
	t.Helper()
	collection, err := findings.List(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(collection.Evidence)
}

func TestRunImportsEachSuccessfulStep(t *testing.T) {
	dir := fixture(t)
	fake := &scriptedExecutor{steps: []scriptedStep{{xml: validNmapXML("alpha")}, {xml: validNmapXML("beta")}}}
	result, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Imports) != 2 {
		t.Fatalf("imports=%+v", result.Imports)
	}
	for index, outcome := range result.Imports {
		if !outcome.Imported || outcome.Error != "" || outcome.Artifact != result.Artifacts[index] || len(outcome.ScanID) != 12 || !outcome.Created {
			t.Fatalf("outcome %d: %+v", index, outcome)
		}
	}
	if got := evidenceCount(t, dir); got != 2 {
		t.Fatalf("evidence=%d", got)
	}
}

func TestRunDoesNotImportFailedStep(t *testing.T) {
	dir := fixture(t)
	// Valid XML with a non-zero exit must not reach the collection.
	fake := &scriptedExecutor{steps: []scriptedStep{{xml: validNmapXML("alpha"), err: errors.New("exit status 1")}}}
	result, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("failed step reported success")
	}
	if len(result.Imports) != 0 {
		t.Fatalf("imports=%+v", result.Imports)
	}
	if got := evidenceCount(t, dir); got != 0 {
		t.Fatalf("evidence=%d", got)
	}
}

func TestRunReportsInvalidXMLWithoutImportingItAndContinues(t *testing.T) {
	dir := fixture(t)
	fake := &scriptedExecutor{steps: []scriptedStep{{xml: "<nmaprun>"}, {xml: validNmapXML("beta")}}}
	result, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("scan completed but run failed: %v", err)
	}
	if len(result.Imports) != 2 || result.Imports[0].Imported || result.Imports[0].Error == "" || !result.Imports[1].Imported {
		t.Fatalf("imports=%+v", result.Imports)
	}
	if fake.calls != 2 {
		t.Fatalf("calls=%d", fake.calls)
	}
	if got := evidenceCount(t, dir); got != 1 {
		t.Fatalf("evidence=%d", got)
	}
}

func TestRunNoImportSkipsImportAndKeepsXML(t *testing.T) {
	dir := fixture(t)
	fake := &scriptedExecutor{steps: []scriptedStep{{xml: validNmapXML("alpha")}, {xml: validNmapXML("beta")}}}
	result, err := (Runner{Executor: fake, NoImport: true}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Imports) != 0 || len(result.Artifacts) != 2 {
		t.Fatalf("result=%+v", result)
	}
	if got := evidenceCount(t, dir); got != 0 {
		t.Fatalf("evidence=%d", got)
	}
	for _, artifact := range result.Artifacts {
		if _, err := os.Stat(filepath.Join(dir, artifact)); err != nil {
			t.Fatal(err)
		}
	}
}
