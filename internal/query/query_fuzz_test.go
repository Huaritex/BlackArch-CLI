package query

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzNormalizeTokens(f *testing.F) {
	f.Add("Wi-Fi  Auditoría")
	f.Add("ñandú; DROP TABLE x --")
	f.Add("\"quoted\" OR NEAR(a b) *")
	f.Add("\xff\xfe\x00 ＡＢＣ ٣")
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		n := Normalize(in)
		if !utf8.ValidString(n) {
			t.Fatalf("UTF-8 inválido: %q", n)
		}
		if n != strings.TrimSpace(n) || strings.Contains(n, "  ") {
			t.Fatalf("espacios sin colapsar: %q", n)
		}
		for _, r := range n {
			if r != ' ' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				t.Fatalf("runa %U no permitida en %q", r, n)
			}
		}
		for _, token := range Tokens(n) {
			if token == "" || strings.ContainsRune(token, ' ') {
				t.Fatalf("token inválido %q", token)
			}
		}
		_ = CategoryKey(in)
		_ = Segments(Tokens(n))
		if m := FTSMatch(in); !utf8.ValidString(m) {
			t.Fatalf("FTSMatch con UTF-8 inválido: %q", m)
		}
	})
}
