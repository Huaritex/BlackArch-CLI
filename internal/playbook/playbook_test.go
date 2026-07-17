package playbook

import (
	"context"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func openTestDB(t *testing.T) *store.DB {
	t.Helper()

	db, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error inesperado: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("Close() error inesperado: %v", err)
		}
	})

	return db
}

// TestAll_ParsesEmbeddedPlaybooksWithoutError es la salvaguarda contra un
// playbooks.json embebido malformado: si el JSON no parsea, cualquier
// llamador (cmd/playbooks, TUI) se entera vía error en vez de un panic al
// arrancar la CLI.
func TestAll_ParsesEmbeddedPlaybooksWithoutError(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All() error inesperado: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("All() no debería devolver una lista vacía de playbooks")
	}

	seen := make(map[string]bool, len(all))
	for _, p := range all {
		if p.Slug == "" {
			t.Errorf("playbook %q tiene slug vacío", p.Name)
		}
		if seen[p.Slug] {
			t.Errorf("slug %q duplicado entre playbooks", p.Slug)
		}
		seen[p.Slug] = true

		if len(p.Steps) == 0 {
			t.Errorf("playbook %q no tiene pasos", p.Slug)
		}
		for _, step := range p.Steps {
			if step.Tool == "" {
				t.Errorf("playbook %q tiene un paso con tool vacío", p.Slug)
			}
		}
	}
}

func TestGet_FindsBySlugAndReportsMissing(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All() error inesperado: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("se necesita al menos un playbook embebido para este test")
	}

	want := all[0]
	got, ok, err := Get(want.Slug)
	if err != nil {
		t.Fatalf("Get() error inesperado: %v", err)
	}
	if !ok || got.Slug != want.Slug {
		t.Fatalf("Get(%q) = %+v, ok=%v; se esperaba encontrar el playbook", want.Slug, got, ok)
	}

	_, ok, err = Get("slug-que-no-existe")
	if err != nil {
		t.Fatalf("Get() error inesperado: %v", err)
	}
	if ok {
		t.Fatal("Get() con un slug inexistente no debería reportar ok=true")
	}
}

func TestResolve_MarksMissingToolsWithoutFailing(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)

	if err := db.UpsertTools(ctx, []store.Tool{
		{Name: "nmap", Version: "1.0", Description: "scanner", Category: "scanner", Homepage: "https://nmap.org"},
	}); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}

	p := Playbook{
		Slug: "test",
		Name: "Test",
		Steps: []Step{
			{Tool: "nmap", Note: "escanear"},
			{Tool: "herramienta-que-no-esta-en-el-catalogo", Note: "no debería romper la resolución"},
		},
	}

	resolved, err := p.Resolve(ctx, db)
	if err != nil {
		t.Fatalf("Resolve() error inesperado: %v", err)
	}
	if len(resolved) != 2 {
		t.Fatalf("Resolve() devolvió %d pasos, se esperaban 2", len(resolved))
	}

	if !resolved[0].InCatalog || resolved[0].Tool.Name != "nmap" {
		t.Errorf("primer paso = %+v, se esperaba nmap resuelto con InCatalog=true", resolved[0])
	}
	if resolved[1].InCatalog {
		t.Errorf("segundo paso = %+v, se esperaba InCatalog=false para una tool inexistente", resolved[1])
	}
	if resolved[1].ToolName != "herramienta-que-no-esta-en-el-catalogo" {
		t.Errorf("ToolName = %q, se esperaba conservar el nombre referenciado aunque no esté en catálogo", resolved[1].ToolName)
	}
}
