package runner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRunLockRecordsOwner(t *testing.T) {
	dir := fixture(t)
	pid := "\"pid\":" + strconv.Itoa(os.Getpid())
	var held []byte
	fake := &fakeExecutor{hook: func() { held, _ = os.ReadFile(filepath.Join(dir, ".run.lock")) }}
	if _, err := (Runner{Executor: fake, NoImport: true}).Run(context.Background(), dir, "nmap-discovery", "192.0.2.1", strings.NewReader("y\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(held), pid) {
		t.Fatalf("lock sin dueño: %q", held)
	}
	if err := os.WriteFile(filepath.Join(dir, ".run.lock"), held, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := (Runner{Executor: fake}).Run(context.Background(), dir, "nmap-discovery", "192.0.2.1", strings.NewReader("y\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "PID "+strconv.Itoa(os.Getpid())) {
		t.Fatalf("el error no dice quién lo tiene: %v", err)
	}
}
