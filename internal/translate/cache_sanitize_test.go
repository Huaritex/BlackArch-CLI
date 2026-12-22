package translate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// La respuesta del proveedor se sanea antes de guardarla y al volver a leerla.
func TestProviderOutputIsSanitizedBeforeCaching(t *testing.T) {
	dir := t.TempDir()
	answer := filepath.Join(dir, "reply")
	if err := os.WriteFile(answer, []byte("hola \x1b]0;PWNED\x07\u202e"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\n/bin/cat > /dev/null\n/bin/cat '"+answer+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	db, err := store.Open(context.Background(), filepath.Join(dir, "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	translator := New(db)
	translator.Provider = "claude"
	first, err := translator.Translate(context.Background(), "hello", "es")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "claude")); err != nil {
		t.Fatal(err)
	}
	cached, err := translator.Translate(context.Background(), "hello", "es")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{first, cached} {
		if !strings.HasPrefix(text, "hola") || strings.ContainsAny(text, "\x1b\x07\u202e") {
			t.Fatalf("%q", text)
		}
	}
}
