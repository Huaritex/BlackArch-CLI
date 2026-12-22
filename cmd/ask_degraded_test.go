package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Meridian #1: un proveedor caído no es "falta configurar".
func TestAskSaysTheProviderFailed(t *testing.T) {
	seedCatalog(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("BLACKARCH_AI_PROVIDER", "claude")

	c, out := commandIO("")
	if err := runAsk(c, []string{"nmap"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "el proveedor de IA falló") || strings.Contains(got, "configurá") {
		t.Fatalf("salida: %q", got)
	}
}
