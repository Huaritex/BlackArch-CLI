package engagement

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScopeContainmentAndExclusions(t *testing.T) {
	s := Scope{Version: 1, Targets: []string{"192.0.2.0/24", "2001:db8::/112"}, Exclude: []string{"192.0.2.9", "2001:db8::9"}}
	for _, target := range []string{"192.0.2.1", "192.0.2.128/25", "2001:db8::1"} {
		if err := s.Allows(target); err != nil {
			t.Errorf("%s should pass: %v", target, err)
		}
	}
	for _, target := range []string{"192.0.2.9", "192.0.2.0/24", "192.0.0.0/16", "198.51.100.1", "2001:db8::/112", "example.com", "-iL /etc/passwd", "192.0.2.1;id", "192.0.2.1/24", "::ffff:192.0.2.1", "fe80::1%eth0", ""} {
		if err := s.Allows(target); err == nil {
			t.Errorf("%q should fail", target)
		}
	}
}

func TestParseScopeStrict(t *testing.T) {
	for _, input := range []string{`{"version":2,"targets":["192.0.2.1"]}`, `{"version":1,"targets":[]}`, `{"version":1,"targets":["192.0.2.1"],"typo":true}`, `{"version":1,"targets":["192.0.2.1"]} {}`, `{"version":1,"targets":["192.0.2.1"],"targets":["0.0.0.0/0"]}`, `null`, strings.Repeat(" ", maxDocumentSize+1)} {
		if _, err := ParseScope(strings.NewReader(input)); err == nil {
			t.Errorf("invalid scope accepted: %.100s", input)
		}
	}
}

func TestCreateLoadPermissionsAndNoOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "assessment")
	scope := Scope{Version: 1, Targets: []string{"192.0.2.1"}}
	if _, err := Create(dir, scope, ""); err == nil {
		t.Fatal("empty authorization accepted")
	}
	if _, err := Create(dir, scope, "Autorización de laboratorio"); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Authorization != "Autorización de laboratorio" {
		t.Fatal(got)
	}
	if _, err := Create(dir, scope, "replace"); err == nil {
		t.Fatal("overwrote existing engagement")
	}
	for _, name := range []string{"scope.json", "AUTHORIZATION.md"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatal(info.Mode())
		}
	}
	if err := os.Chmod(filepath.Join(dir, "scope.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("public scope accepted")
	}
}

func TestLoadRejectsSymlinks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "assessment")
	if _, err := Create(dir, Scope{Version: 1, Targets: []string{"192.0.2.1"}}, "authorized"); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(dir, "scope.json")
	if err := os.Rename(original, original+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original+".old", original); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("symlink scope accepted")
	}
}

func TestScopeSizeLimits(t *testing.T) {
	ok := []string{"10.0.0.0/16", "10.0.0.0/24", "192.0.2.1", "2001:db8::/112", "2001:db8::1"}
	bad := []string{"10.0.0.0/15", "0.0.0.0/0", "10.0.0.0/8", "2001:db8::/111", "::/0", "2001:db8::/64"}
	for _, v := range ok {
		if err := (Scope{Version: 1, Targets: []string{v}}).Validate(); err != nil {
			t.Errorf("%s debería aceptarse: %v", v, err)
		}
	}
	for _, v := range bad {
		if err := (Scope{Version: 1, Targets: []string{v}}).Validate(); err == nil {
			t.Errorf("%s debería rechazarse sin override", v)
		}
		if err := (Scope{Version: 1, Targets: []string{v}, AllowLargeScope: true}).Validate(); err != nil {
			t.Errorf("%s con override: %v", v, err)
		}
	}
	// Una exclusión amplia no es un riesgo de tamaño.
	if err := (Scope{Version: 1, Targets: []string{"10.0.0.0/24"}, Exclude: []string{"10.0.0.0/8"}}).Validate(); err != nil {
		t.Errorf("exclusión amplia: %v", err)
	}
}

func TestLargeScopeOverrideIsRecordedAndNotAcceptedFromInput(t *testing.T) {
	if _, err := ParseScope(strings.NewReader(`{"version":1,"targets":["10.0.0.0/24"],"allow_large_scope":true}`)); err == nil {
		t.Fatal("el archivo de entrada no puede traer allow_large_scope")
	}
	scope, err := ParseScope(strings.NewReader(`{"version":1,"targets":["10.0.0.0/8"]}`))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "e")
	if _, err := Create(dir, scope, "autorizado"); err == nil {
		t.Fatal("Create debe rechazar /8 sin override")
	}
	scope.AllowLargeScope = true
	if _, err := Create(dir, scope, "autorizado"); err != nil {
		t.Fatal(err)
	}
	e, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Scope.AllowLargeScope || !strings.Contains(e.Authorization, "--allow-large-scope") {
		t.Fatalf("override no registrado: %+v", e)
	}
}
