package textsafe

import "testing"

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"hola\nmundo\t!":        "hola\nmundo\t!",
		"a\x1b]52;c;Zm9v\x07b":  "ab",
		"a\x1b]0;titulo\x1b\\b": "ab",
		"a\x1b[31mrojo\x1b[0mb": "arojob",
		"x\r\ny":                "x\ny",
		"c1\u009bz":             "c1z",
		"\x1b":                  "",
		"ñandú ✓":               "ñandú ✓",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestSanitizeShowsBidiAndZeroWidth(t *testing.T) {
	in := "admin\u202e txt.exe\u200b\u2066x\u2069\ufeff ok\u200d\u200c"
	got := Sanitize(in)
	want := `admin\u202e txt.exe\u200b\u2066x\u2069\ufeff ok` + "\u200d\u200c"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestSanitizeDropsLeadingBOMAndIsIdempotent(t *testing.T) {
	got := Sanitize("\ufeffa\u202eb")
	if got != `a\u202eb` || Sanitize(got) != got {
		t.Fatalf("%q", got)
	}
}
