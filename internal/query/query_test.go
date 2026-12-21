package query

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"Escáner":          "escaner",
		"contraseña":       "contrasena",
		"ÑANDÚ Über":       "nandu uber",
		"wi-fi":            "wi fi",
		"wi_fi":            "wi fi",
		"  wi   fi  ":      "wi fi",
		"c++":              "c",
		`"quoted" * NEAR(`: "quoted near",
		"---":              "",
		"":                 "",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, se esperaba %q", in, got, want)
		}
	}
}

func TestCategoryKeyIgnoresSeparators(t *testing.T) {
	for _, in := range []string{"wi-fi", "wi fi", "WiFi", "wi_fi"} {
		if got := CategoryKey(in); got != "wifi" {
			t.Errorf("CategoryKey(%q) = %q, se esperaba wifi", in, got)
		}
	}
}

func TestFTSMatchSeparatorEquivalence(t *testing.T) {
	want := FTSMatch("wifi")
	for _, in := range []string{"wi-fi", "wi fi", "WIFI", "Wi_Fi", "wifi"} {
		if got := FTSMatch(in); got != want {
			t.Errorf("FTSMatch(%q) = %s, se esperaba igual a FTSMatch(wifi) = %s", in, got, want)
		}
	}
}

func TestFTSMatchSynonyms(t *testing.T) {
	got := FTSMatch("escaner")
	for _, term := range []string{`"escaner"`, `"scanner"`} {
		if !strings.Contains(got, term) {
			t.Errorf("FTSMatch(escaner) = %s, falta %s", got, term)
		}
	}
	if got := FTSMatch("fuerza bruta"); got != FTSMatch("brute-force") {
		t.Errorf("fuerza bruta y brute-force deben expandirse igual: %s vs %s", got, FTSMatch("brute-force"))
	}
}

func TestFTSMatchKeepsUserInputInsideQuotes(t *testing.T) {
	inputs := []string{`"`, `*`, `NEAR(`, `:`, `-`, `---`, `a OR b`, `x AND NOT y`, `^`, `name:nmap`, `'; DROP TABLE tools; --`}
	for _, in := range inputs {
		got := FTSMatch(in)
		if got == "" {
			continue
		}
		// Ninguna expresión generada puede contener operadores o comillas
		// sin emparejar fuera de frases entre comillas.
		stripped := strings.NewReplacer(`"`, "").Replace(got)
		for _, bad := range []string{"*", ":", "(", ")", "^", "'", ";", "-", "--"} {
			if strings.Contains(stripped, bad) && bad != "(" && bad != ")" {
				t.Errorf("FTSMatch(%q) = %s contiene %q fuera de comillas", in, got, bad)
			}
		}
		if strings.Count(got, `"`)%2 != 0 {
			t.Errorf("FTSMatch(%q) = %s tiene comillas desbalanceadas", in, got)
		}
	}
	if got := FTSMatch(`---`); got != "" {
		t.Errorf("FTSMatch(---) = %q, se esperaba vacío", got)
	}
}

func TestFTSMatchEmptyWhenNoTokens(t *testing.T) {
	for _, in := range []string{"", "   ", "-_-", `"*"`} {
		if got := FTSMatch(in); got != "" {
			t.Errorf("FTSMatch(%q) = %q, se esperaba vacío", in, got)
		}
	}
}

func TestSynonymGroupsDoNotOverlap(t *testing.T) {
	seen := map[string]string{}
	for _, group := range synonymGroups {
		for _, phrase := range group {
			p := Normalize(phrase)
			if prev, dup := seen[p]; dup {
				t.Errorf("la frase %q aparece en dos grupos (%q y %q)", p, prev, phrase)
			}
			seen[p] = phrase
		}
	}
}

func TestDistance(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"abc", "", 3},
		{"nmap", "nmap", 0},
		{"nmpa", "nmap", 1}, // transposición
		{"craker", "cracker", 1},
		{"kitten", "sitting", 3},
		{"escaner", "escáner", 1},
	}
	for _, c := range cases {
		if got := Distance(c.a, c.b); got != c.want {
			t.Errorf("Distance(%q, %q) = %d, se esperaba %d", c.a, c.b, got, c.want)
		}
	}
}

func TestThreshold(t *testing.T) {
	if Threshold(8) != 2 || Threshold(9) != 3 {
		t.Fatalf("Threshold(8)=%d Threshold(9)=%d", Threshold(8), Threshold(9))
	}
}

func TestClosestRespectsThresholdAndOrder(t *testing.T) {
	got := Closest("cracer", []string{"cracker", "crack", "zzz", "cracer"}, 5)
	if len(got) != 2 || got[0] != "cracker" || got[1] != "crack" {
		t.Fatalf("Closest() = %v", got)
	}
	if got := Closest("ab", []string{"abc"}, 3); got != nil {
		t.Fatalf("término corto no debe sugerir: %v", got)
	}
	if got := Closest("cracer", []string{"cracker"}, 0); got != nil {
		t.Fatalf("max=0 debe devolver nil: %v", got)
	}
}
