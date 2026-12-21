package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/docs"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func showFakeBinary(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "executed")
	script := "#!/bin/sh\necho ran > '" + sentinel + "'\necho usage\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MANPATH", t.TempDir())
	return sentinel
}

func showFlags(t *testing.T) {
	t.Helper()
	jsonOutput, showOffline, showNoTranslate = true, true, true
	t.Cleanup(func() {
		jsonOutput, showOffline, showNoTranslate, showAllowExec, showMetaOnly = false, false, false, false, false
	})
}

func TestShowFallbackToLocalState(t *testing.T) {
	seedCatalog(t) // solo contiene "nmap" del catálogo de prueba
	sentinel := showFakeBinary(t, "zz-show-local")
	showFlags(t)

	c, out := commandIO("")
	if err := runShow(c, []string{"zz-show-local"}); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido %q: %v", out.String(), err)
	}
	if got["origin"] != docs.OriginPATH {
		t.Errorf("origin = %v", got["origin"])
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("show ejecutó el binario sin --allow-exec")
	}
}

func TestShowUnknownToolClearError(t *testing.T) {
	seedCatalog(t)
	showFlags(t)
	c, _ := commandIO("")
	err := runShow(c, []string{"zz-no-existe-jamas"})
	if !errors.Is(err, docs.ErrUnknownTool) || !strings.Contains(err.Error(), "search") {
		t.Fatalf("err = %v", err)
	}
	if errors.Is(err, store.ErrToolNotFound) {
		t.Fatal("el error crudo del store no debe filtrarse")
	}
}

func TestShowCatalogToolIsPassiveByDefault(t *testing.T) {
	seedCatalog(t)
	sentinel := showFakeBinary(t, "nmap") // "nmap" sí está en el catálogo de prueba
	showFlags(t)
	c, out := commandIO("")
	if err := runShow(c, []string{"nmap"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("show ejecutó el binario del catálogo sin --allow-exec")
	}
	if !strings.Contains(out.String(), `"origin"`) {
		t.Errorf("falta origin en %q", out.String())
	}
}
