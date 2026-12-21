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

func TestSanitizeStripsBidiAndZeroWidth(t *testing.T) {
	in := "admin‮ txt.exe​⁦x⁩\ufeff ok‍‌"
	got := Sanitize(in)
	want := "admin txt.exex ok‍‌"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
