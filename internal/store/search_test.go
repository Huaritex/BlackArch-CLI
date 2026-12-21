package store

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func seedSearchTools(t *testing.T, db *DB) {
	t.Helper()
	tools := []Tool{
		{Name: "aircrack-ng", Description: "Wi-Fi password cracker", Category: "blackarch-wireless", Version: "1"},
		{Name: "wifite", Description: "Wireless attack tool", Category: "blackarch-wireless", Version: "1"},
		{Name: "wifi-honey", Description: "Wi Fi honeypot", Category: "blackarch-honeypot", Version: "1"},
		{Name: "reaver", Description: "WPS attack against wifi", Category: "blackarch-wireless", Version: "1"},
		{Name: "john", Description: "Password cracker", Category: "blackarch-cracker", Version: "1"},
		{Name: "hashcat", Description: "Advanced password recovery", Category: "blackarch-cracker", Version: "1"},
		{Name: "nmap", Description: "Network exploration tool and port scanner", Category: "blackarch-scanner", Version: "1"},
		{Name: "ncat", Description: "nmap nmap nmap compatible netcat", Category: "blackarch-networking", Version: "1"},
		{Name: "zmap", Description: "Internet scanner", Category: "blackarch-scanner", Version: "1"},
	}
	if err := db.UpsertTools(context.Background(), tools); err != nil {
		t.Fatalf("UpsertTools() error inesperado: %v", err)
	}
}

func names(tools []Tool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

func TestSearchSeparatorVariantsReturnSameSet(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	base, err := db.Search(ctx, "wifi", "")
	if err != nil {
		t.Fatalf("Search(wifi) error inesperado: %v", err)
	}
	if len(base) == 0 {
		t.Fatal("Search(wifi) no devolvió resultados")
	}
	want := names(base)
	for _, q := range []string{"wi-fi", "wi fi", "WiFi", "wi_fi"} {
		got, err := db.Search(ctx, q, "")
		if err != nil {
			t.Fatalf("Search(%q) error inesperado: %v", q, err)
		}
		if !reflect.DeepEqual(names(got), want) {
			t.Errorf("Search(%q) = %v, se esperaba el mismo conjunto que wifi: %v", q, names(got), want)
		}
	}
}

func TestSearchCategoryShortNameResolves(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	got, err := db.Search(ctx, "password", "cracker")
	if err != nil {
		t.Fatalf("Search(password, cracker) error inesperado: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("Search(password, cracker) devolvió 0 resultados")
	}
	for _, tool := range got {
		if tool.Category != "blackarch-cracker" {
			t.Errorf("resultado fuera de la categoría resuelta: %+v", tool)
		}
	}
}

func TestSearchCategoryNotFoundReturnsSuggestion(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	_, err := db.Search(ctx, "password", "crackr")
	if !errors.Is(err, ErrCategoryNotFound) {
		t.Fatalf("err = %v, se esperaba ErrCategoryNotFound", err)
	}
	var notFound *CategoryNotFoundError
	if !errors.As(err, &notFound) {
		t.Fatalf("err no es *CategoryNotFoundError: %T", err)
	}
	if !reflect.DeepEqual(notFound.Suggestions, []string{"blackarch-cracker"}) {
		t.Fatalf("Suggestions = %v, se esperaba [blackarch-cracker]", notFound.Suggestions)
	}
	if !strings.Contains(err.Error(), `"blackarch-cracker"`) {
		t.Fatalf("mensaje sin sugerencia: %v", err)
	}
}

func TestSearchCategoryNotFoundWithoutSuggestionsSaysHowToList(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	_, err := db.Search(ctx, "x", "zzzzqqqq")
	if !errors.Is(err, ErrCategoryNotFound) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "categories") {
		t.Fatalf("mensaje sin guía: %v", err)
	}
}

func TestSearchEmptyCategoryMeansNoFilter(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	got, err := db.Search(ctx, "nmap", "")
	if err != nil {
		t.Fatalf("Search(nmap, \"\") error inesperado: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("sin filtro no encontró nmap")
	}
}

func TestSearchAccentInsensitiveAndSynonyms(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	for _, q := range []string{"escaner", "escáner", "scanner"} {
		got, err := db.Search(ctx, q, "")
		if err != nil {
			t.Fatalf("Search(%q) error inesperado: %v", q, err)
		}
		found := false
		for _, tool := range got {
			if tool.Name == "zmap" {
				found = true
			}
		}
		if !found {
			t.Errorf("Search(%q) = %v, se esperaba zmap", q, names(got))
		}
	}
}

func TestSearchExactNameFirst(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	got, err := db.Search(ctx, "nmap", "")
	if err != nil {
		t.Fatalf("Search(nmap) error inesperado: %v", err)
	}
	if len(got) < 2 || got[0].Name != "nmap" {
		t.Fatalf("Search(nmap) = %v, se esperaba nmap primero", names(got))
	}
}

func TestSearchZeroResultsSuggestsTerm(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	result, err := db.SearchDetailed(ctx, "nmpa", "")
	if err != nil {
		t.Fatalf("SearchDetailed() error inesperado: %v", err)
	}
	if len(result.Tools) != 0 {
		t.Fatalf("se esperaba 0 resultados, hubo %d", len(result.Tools))
	}
	if !reflect.DeepEqual(result.Suggestions, []string{"nmap"}) {
		t.Fatalf("Suggestions = %v, se esperaba [nmap]", result.Suggestions)
	}
}

func TestSearchDetailedNoSuggestionWhenResults(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	result, err := db.SearchDetailed(ctx, "nmap", "")
	if err != nil {
		t.Fatalf("SearchDetailed() error inesperado: %v", err)
	}
	if len(result.Tools) == 0 || result.Suggestions == nil || len(result.Suggestions) != 0 {
		t.Fatalf("result = %+v", result)
	}
}

func TestSearchDetailedNoSuggestionForUnknownGibberish(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	result, err := db.SearchDetailed(ctx, "qqqqqqqqqq", "")
	if err != nil {
		t.Fatalf("SearchDetailed() error inesperado: %v", err)
	}
	if result.Suggestions == nil || len(result.Suggestions) != 0 {
		t.Fatalf("Suggestions = %v, se esperaba vacío no nil", result.Suggestions)
	}
}

func TestSearchHostileInputDoesNotBreakQuery(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	for _, q := range []string{`"`, `*`, `NEAR(`, `:`, `-`, `---`, `-nmap`, `nmap OR john`, `name:nmap`, `"unterminated`, `a AND b NOT c`, `'; DROP TABLE tools; --`} {
		if _, err := db.Search(ctx, q, ""); err != nil {
			t.Errorf("Search(%q) error inesperado: %v", q, err)
		}
		if _, err := db.SearchDetailed(ctx, q, ""); err != nil {
			t.Errorf("SearchDetailed(%q) error inesperado: %v", q, err)
		}
	}

	// La tabla debe seguir intacta tras las consultas hostiles.
	all, err := db.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() tras consultas hostiles: %v", err)
	}
	if len(all) != 9 {
		t.Fatalf("ListTools() = %d herramientas, se esperaban 9", len(all))
	}
}

func TestSearchDashOnlyIsEmptyNotError(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	seedSearchTools(t, db)

	got, err := db.Search(ctx, "---", "")
	if err != nil || len(got) != 0 {
		t.Fatalf("Search(---) = %v, %v; se esperaba vacío sin error", names(got), err)
	}
}
