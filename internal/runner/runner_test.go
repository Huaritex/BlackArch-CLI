package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

type call struct {
	name string
	args []string
	dir  string
}
type fakeExecutor struct {
	calls []call
	err   error
	hook  func()
}

func (f *fakeExecutor) Run(_ context.Context, name string, args []string, dir string, stdout, stderr io.Writer) error {
	f.calls = append(f.calls, call{name, args, dir})
	// Como nmap, deja un XML válido en -oX; el hook puede reemplazarlo.
	for index, arg := range args {
		if arg == "-oX" {
			if err := os.WriteFile(args[index+1], []byte(validNmapXML("fake")), 0600); err != nil {
				return err
			}
		}
	}
	if f.hook != nil {
		f.hook()
	}
	_, _ = io.WriteString(stdout, "fake nmap stdout\n")
	_, _ = io.WriteString(stderr, "fake stderr\n")
	return f.err
}

func fixture(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "engagement")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24", "2001:db8::/112"}, Exclude: []string{"192.0.2.9"}}, "lab authorized"); err != nil {
		t.Fatal(err)
	}
	return dir
}
func events(t *testing.T, dir string) []Event {
	t.Helper()
	file, err := os.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	var all []Event
	for {
		var event Event
		err := dec.Decode(&event)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, event)
	}
	return all
}

func TestRunConfirmsEachStepAndAudits(t *testing.T) {
	dir := fixture(t)
	fake := &fakeExecutor{}
	var output bytes.Buffer
	result, err := (Runner{Executor: fake, NoImport: true}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("yes\ny\n"), &output, &output)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != 2 || len(result.Artifacts) != 2 {
		t.Fatalf("calls=%d result=%+v", len(fake.calls), result)
	}
	for index, c := range fake.calls {
		expected := []string{"-sn", "-n", "-oX", filepath.Join(dir, result.Artifacts[index]), "192.0.2.1"}
		if index == 1 {
			expected = []string{"-sT", "-sV", "-n", "-oX", filepath.Join(dir, result.Artifacts[index]), "192.0.2.1"}
		}
		if c.name != "nmap" || c.dir != dir || !reflect.DeepEqual(c.args, expected) {
			t.Fatalf("unexpected command: %+v", c)
		}
		info, err := os.Stat(filepath.Join(dir, result.Artifacts[index]))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
	}
	all := events(t, dir)
	var statuses []string
	for _, e := range all {
		statuses = append(statuses, e.Status)
		if e.RunID != result.RunID {
			t.Fatal("missing run id")
		}
	}
	if !reflect.DeepEqual(statuses, []string{"started", "step_started", "step_completed", "step_started", "step_completed", "completed"}) {
		t.Fatal(statuses)
	}
	if strings.Count(output.String(), "¿Ejecutar?") != 2 {
		t.Fatal(output.String())
	}
	if _, err := os.Stat(filepath.Join(dir, ".run.lock")); !os.IsNotExist(err) {
		t.Fatal("lock not removed")
	}
}

func TestRunRejectsScopeAndUnknownTemplatesWithoutProcess(t *testing.T) {
	for _, target := range []string{"198.51.100.1", "192.0.2.9", "192.0.2.0/24", "example.com", "192.0.2.1;id", "-iL"} {
		fake := &fakeExecutor{}
		_, err := (Runner{Executor: fake}).Run(context.Background(), fixture(t), "nmap-recon", target, strings.NewReader("y\ny\n"), io.Discard, io.Discard)
		if err == nil || len(fake.calls) != 0 {
			t.Fatalf("target %q: %v", target, err)
		}
	}
	fake := &fakeExecutor{}
	_, err := (Runner{Executor: fake}).Run(context.Background(), fixture(t), "wifi-audit", "192.0.2.1", strings.NewReader("y\n"), io.Discard, io.Discard)
	if err == nil || len(fake.calls) != 0 {
		t.Fatal("unreviewed template executed")
	}
}

func TestRunCancellationAndEOFStopNextStep(t *testing.T) {
	for _, answer := range []string{"n\n", "", "y"} {
		dir := fixture(t)
		fake := &fakeExecutor{}
		_, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader(answer), io.Discard, io.Discard)
		if !errors.Is(err, ErrCancelled) || len(fake.calls) != 0 {
			t.Fatalf("%q: %v calls=%d", answer, err, len(fake.calls))
		}
		all := events(t, dir)
		if all[len(all)-1].Status != "cancelled" {
			t.Fatal(all)
		}
	}
	dir := fixture(t)
	fake := &fakeExecutor{}
	_, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\nn\n"), io.Discard, io.Discard)
	if !errors.Is(err, ErrCancelled) || len(fake.calls) != 1 {
		t.Fatalf("%v calls=%d", err, len(fake.calls))
	}
}

func TestRunFailsClosedWhenAuditUnavailable(t *testing.T) {
	dir := fixture(t)
	if err := os.Mkdir(filepath.Join(dir, "audit.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	fake := &fakeExecutor{}
	_, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err == nil || len(fake.calls) != 0 {
		t.Fatalf("%v calls=%d", err, len(fake.calls))
	}
}

func TestRunStopsOnProcessErrorAndScopeChange(t *testing.T) {
	dir := fixture(t)
	fake := &fakeExecutor{err: errors.New("process failure")}
	_, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err == nil || len(fake.calls) != 1 {
		t.Fatalf("%v calls=%d", err, len(fake.calls))
	}
	all := events(t, dir)
	if all[len(all)-1].Status != "failed" {
		t.Fatal(all)
	}
	dir = fixture(t)
	fake = &fakeExecutor{hook: func() {
		if err := os.WriteFile(filepath.Join(dir, "AUTHORIZATION.md"), []byte("changed"), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	_, err = (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard)
	if err == nil || len(fake.calls) != 1 {
		t.Fatalf("scope changed: %v calls=%d", err, len(fake.calls))
	}
}

func TestRunIPv6AndContext(t *testing.T) {
	fake := &fakeExecutor{}
	_, err := (Runner{Executor: fake}).Run(context.Background(), fixture(t), "nmap-recon", "2001:db8::1", strings.NewReader("y\nn\n"), io.Discard, io.Discard)
	if !errors.Is(err, ErrCancelled) || len(fake.calls) != 1 || fake.calls[0].args[0] != "-6" {
		t.Fatalf("%v %+v", err, fake.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fake = &fakeExecutor{}
	_, err = (Runner{Executor: fake}).Run(ctx, fixture(t), "nmap-recon", "192.0.2.1", strings.NewReader("y\n"), io.Discard, io.Discard)
	if !errors.Is(err, context.Canceled) || len(fake.calls) != 0 {
		t.Fatal(err)
	}
}

func TestRunAssumeYesSkipsPromptAndAuditsConfirmation(t *testing.T) {
	dir := fixture(t)
	fake := &fakeExecutor{}
	var output bytes.Buffer
	// stdin vacío: con --yes no debe leerse.
	result, err := (Runner{Executor: fake, NoImport: true, AssumeYes: true}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader(""), &output, &output)
	if err != nil || len(result.Artifacts) != 2 || len(fake.calls) != 2 {
		t.Fatalf("err=%v result=%+v calls=%d", err, result, len(fake.calls))
	}
	if strings.Contains(output.String(), "¿Ejecutar?") {
		t.Fatalf("no debe preguntar con --yes: %s", output.String())
	}
	for _, e := range events(t, dir) {
		if e.Confirmation != "yes_flag" {
			t.Fatalf("evento sin confirmation=yes_flag: %+v", e)
		}
	}
}

func TestRunInteractiveAuditsConfirmation(t *testing.T) {
	dir := fixture(t)
	if _, err := (Runner{Executor: &fakeExecutor{}, NoImport: true}).Run(context.Background(), dir, "nmap-recon", "192.0.2.1", strings.NewReader("y\ny\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, e := range events(t, dir) {
		if e.Confirmation != "interactive" {
			t.Fatalf("esperaba interactive: %+v", e)
		}
	}
}
