package textsafe

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzSanitize(f *testing.F) {
	f.Add("hola\tmundo\n")
	f.Add("\x1b[31mrojo\x1b[0m")
	f.Add("\x1b]52;c;ZXZpbA==\x07fin")
	f.Add("a\u202eb\u200bc\ufeffd\u2066e")
	f.Add("\x1b\x1b[\x1bP\x1b")
	f.Add("\xff\xfe\x80\u0085\u009b31m")
	f.Fuzz(func(t *testing.T, in string) {
		out := Sanitize(in)
		if !utf8.ValidString(out) {
			t.Fatalf("salida con UTF-8 inválido: %q", out)
		}
		for _, r := range out {
			if r == 0x1b || IsInvisible(r) || (unicode.IsControl(r) && r != '\n' && r != '\t') {
				t.Fatalf("runa prohibida %U en %q (entrada %q)", r, out, in)
			}
		}
		if again := Sanitize(out); again != out {
			t.Fatalf("no idempotente: %q -> %q", out, again)
		}
		if len(out) > 3*len(in)+utf8.UTFMax {
			t.Fatalf("la salida creció de forma anómala: %d -> %d", len(in), len(out))
		}
	})
}

func FuzzIsInvisible(f *testing.F) {
	for _, r := range []rune{'a', 0x200b, 0x202e, 0x2066, 0xfeff, 0x061c, 0x1b, -1, 0x10ffff, 0xd800} {
		f.Add(r)
	}
	f.Fuzz(func(t *testing.T, r rune) {
		if IsInvisible(r) && utf8.ValidRune(r) && strings.ContainsRune(Sanitize("x"+string(r)), r) {
			t.Fatalf("%U es invisible pero Sanitize lo conserva", r)
		}
		if strings.ContainsRune(Sanitize("x"+string(r)+"y"), 0x1b) {
			t.Fatalf("ESC sobrevive para %U", r)
		}
	})
}
