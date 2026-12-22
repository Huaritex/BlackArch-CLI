package render

import (
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

// goldmark decodifica las referencias de carácter después de que la entrada ya
// se saneó: "&#27;" no puede acabar como ESC en la terminal.
func TestCharacterReferencesCannotInjectControls(t *testing.T) {
	inputs := []string{
		"a &#27;]52;c;aGk=&#7; b",
		"a &#x1b;[2J b &#X9;",
		"a &#0000027;[8m b",
		"a &#2&#27;7; b",
		"a &#x202e;txt &#8238; &rlm; &NoBreak; b",
		"a &#27[8m b `&#x1b[8m` ~~&#27[8m~~ **&#27[8m**",
		"a &#x10000001b;[8m b &#4294967323;[8m c",
		"a &#2\nb &#7",
		"<div>&#27[8m</div>\n\n<span>&#27</span> x",
		"[l&#27;x](http://x/)\n\n# t&#27;t\n\n| a |\n|---|\n| &#27;[31m |\n\n> &#27;c",
	}
	for name, render := range map[string]func(string, int) (string, error){"plain": PlainMarkdown, "color": Markdown} {
		for _, in := range inputs {
			out, err := render(in, 80)
			if err != nil {
				t.Fatal(err)
			}
			rest := out
			if name == "color" {
				rest = sgr.ReplaceAllString(out, "")
			}
			bad := strings.IndexFunc(rest, func(r rune) bool {
				return r != '\n' && r != '\t' && (unicode.IsControl(r) || textsafe.IsInvisible(r))
			})
			if bad >= 0 || strings.Contains(out, "\x1b[8m") {
				t.Errorf("%s %q: salida con control: %q", name, in, rest)
			}
		}
	}
}

// Referencias anidadas no pueden costar una pasada por nivel.
func TestNestedReferencesAreNeutralizedInOnePass(t *testing.T) {
	in := strings.Repeat("&#2", 100_000) + strings.Repeat("&#27;7;", 100_000)
	start := time.Now()
	neutralizeReferences(in)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("tardó %s", elapsed)
	}
}

func TestOrdinaryReferencesStillDecode(t *testing.T) {
	out, err := PlainMarkdown("A &amp; B &lt;x&gt; &copy;", 80)
	if err != nil || !strings.Contains(out, "A & B <x> ©") {
		t.Fatalf("%q %v", out, err)
	}
}
