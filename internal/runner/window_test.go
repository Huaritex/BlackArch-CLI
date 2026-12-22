package runner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

func TestRunOutsideAuthorizationWindow(t *testing.T) {
	start := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	dir := filepath.Join(t.TempDir(), "engagement")
	scope := engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}, NotBefore: &start, NotAfter: &end}
	if _, err := engagement.Create(dir, scope, "lab"); err != nil {
		t.Fatal(err)
	}
	for name, at := range map[string]time.Time{"antes": start.Add(-time.Second), "después": end} {
		fake := &fakeExecutor{}
		r := Runner{Executor: fake, NoImport: true, AssumeYes: true, Now: func() time.Time { return at }}
		if _, err := r.Run(context.Background(), dir, "nmap-discovery", "192.0.2.10", strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Errorf("%s: ejecutado", name)
		}
		if len(fake.calls) != 0 {
			t.Errorf("%s: se lanzó un proceso", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl")); !os.IsNotExist(err) {
		t.Error("un rechazo previo no debe escribir auditoría")
	}

	// La ventana puede cerrarse mientras se espera la confirmación.
	clock := start.Add(time.Minute)
	fake := &fakeExecutor{}
	r := Runner{Executor: fake, NoImport: true, Now: func() time.Time {
		at := clock
		clock = end
		return at
	}}
	if _, err := r.Run(context.Background(), dir, "nmap-discovery", "192.0.2.10", strings.NewReader("y\n"), io.Discard, io.Discard); err == nil || len(fake.calls) != 0 {
		t.Fatalf("ventana cerrada tras confirmar: %v, %d procesos", err, len(fake.calls))
	}
}

func TestPlanCountsAddressesAndWarnsOutsideWindow(t *testing.T) {
	past := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "engagement")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"192.0.2.0/24"}, NotAfter: &past}, "lab"); err != nil {
		t.Fatal(err)
	}
	plan, err := Plan(dir, "nmap-discovery", "192.0.2.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Addresses != "16" || plan.WindowWarning == "" {
		t.Fatalf("direcciones=%s aviso=%q", plan.Addresses, plan.WindowWarning)
	}
}
