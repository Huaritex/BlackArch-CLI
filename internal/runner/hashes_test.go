package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// La auditoría liga cada evento al scope, la autorización y el binario usados.
// Usa el ejecutor real con un nmap falso: no requiere nmap instalado.
func TestAuditRecordsScopeAuthorizationAndExecutable(t *testing.T) {
	dir := fixture(t)
	bin := t.TempDir()
	nmap := filepath.Join(bin, "nmap")
	script := []byte("#!/bin/sh\nwhile [ \"$1\" != -oX ]; do shift; done\nprintf '%s' '" + validNmapXML("fake") + "' > \"$2\"\n")
	if err := os.WriteFile(nmap, script, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if _, err := (Runner{NoImport: true, AssumeYes: true}).Run(context.Background(), dir, "nmap-discovery", "192.0.2.10", strings.NewReader(""), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	digest := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	lines := strings.Split(strings.TrimSpace(string(read("audit.jsonl"))), "\n")
	for i, line := range lines {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event["scope_sha256"] != digest(read("scope.json")) || event["authorization_sha256"] != digest(read("AUTHORIZATION.md")) {
			t.Fatalf("línea %d sin huellas del alcance: %s", i+1, line)
		}
		if step := event["status"] == "step_started" || event["status"] == "step_completed"; step && (event["executable"] != nmap || event["executable_sha256"] != digest(script)) {
			t.Fatalf("línea %d sin huella del ejecutable: %s", i+1, line)
		}
	}
	if len(lines) != 4 {
		t.Fatalf("%d líneas", len(lines))
	}
}

// Un paso que no llega a lanzarse no hereda el ejecutable del anterior.
func TestCancelledStepDoesNotInheritExecutable(t *testing.T) {
	dir := fixture(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nmap"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if _, err := (Runner{NoImport: true}).Run(context.Background(), dir, "nmap-recon", "192.0.2.10", strings.NewReader("y\nn\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("el segundo paso se rechazó")
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, `"status":"cancelled"`) || strings.Contains(last, `"executable`) {
		t.Fatalf("evento final: %s", last)
	}
}
