package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// seedSearchCatalog crea una base temporal con categorías parecidas a las
// reales (blackarch-cracker, blackarch-wireless) para probar runSearch.
func seedSearchCatalog(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	db, err := openOrCreateDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tools := []store.Tool{
		{Name: "john", Description: "Password cracker", Category: "blackarch-cracker", Version: "1"},
		{Name: "hashcat", Description: "Advanced password recovery", Category: "blackarch-cracker", Version: "1"},
		{Name: "aircrack-ng", Description: "Wi-Fi cracking suite", Category: "blackarch-wireless", Version: "1"},
		{Name: "nmap", Description: "Network scanner", Category: "blackarch-scanner", Version: "1"},
	}
	if err := db.UpsertTools(context.Background(), tools); err != nil {
		t.Fatal(err)
	}
}

// withSearchCategory fija el flag --category y lo restaura al terminar.
func withSearchCategory(t *testing.T, value string) {
	t.Helper()
	old := searchCategory
	searchCategory = value
	t.Cleanup(func() { searchCategory = old })
}

var exampleCategoryFlag = regexp.MustCompile(`--category\s+(\S+)`)

// Los ejemplos de ayuda deben ser comandos válidos: su --category tiene que
// resolver contra el catálogo y devolver resultados.
func TestSearchHelpExampleIsValid(t *testing.T) {
	seedSearchCatalog(t)
	matches := exampleCategoryFlag.FindAllStringSubmatch(searchCmd.Example, -1)
	if len(matches) == 0 {
		t.Fatal("el ejemplo de search no usa --category")
	}
	for _, m := range matches {
		withSearchCategory(t, m[1])
		c, out := commandIO("")
		if err := runSearch(c, []string{"password"}); err != nil {
			t.Fatalf("ejemplo --category %s falló: %v", m[1], err)
		}
		if strings.Contains(out.String(), "No se encontraron") {
			t.Fatalf("ejemplo --category %s no devolvió resultados:\n%s", m[1], out.String())
		}
	}
}

func TestSearchShortCategoryResolvesFromCLI(t *testing.T) {
	seedSearchCatalog(t)
	withSearchCategory(t, "cracker")
	c, out := commandIO("")
	if err := runSearch(c, []string{"password"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "john") {
		t.Fatalf("salida sin john:\n%s", out.String())
	}
}

func TestSearchUnknownCategoryIsErrorWithSuggestion(t *testing.T) {
	seedSearchCatalog(t)
	withSearchCategory(t, "crackr")
	c, out := commandIO("")
	err := runSearch(c, []string{"password"})
	if !errors.Is(err, store.ErrCategoryNotFound) {
		t.Fatalf("err = %v, se esperaba ErrCategoryNotFound", err)
	}
	if !strings.Contains(err.Error(), "blackarch-cracker") {
		t.Fatalf("error sin sugerencia: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("un error no debe imprimir resultados: %q", out.String())
	}
}

func TestSearchJSONWrapsResultsAndSuggestions(t *testing.T) {
	seedSearchCatalog(t)
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = false })
	withSearchCategory(t, "")

	c, out := commandIO("")
	if err := runSearch(c, []string{"nmpa"}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Results     []store.Tool `json:"results"`
		Suggestions []string     `json:"suggestions"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido %q: %v", out.String(), err)
	}
	if len(got.Results) != 0 || len(got.Suggestions) != 1 || got.Suggestions[0] != "nmap" {
		t.Fatalf("got = %+v", got)
	}

	c, out = commandIO("")
	if err := runSearch(c, []string{"nmap"}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) == 0 || len(got.Suggestions) != 0 {
		t.Fatalf("got = %+v", got)
	}
}
