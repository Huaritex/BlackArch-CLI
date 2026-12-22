package render

import (
	"regexp"
	"strings"
	"testing"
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

func TestOrdinaryReferencesStillDecode(t *testing.T) {
	out, err := PlainMarkdown("A &amp; B &lt;x&gt; &copy;", 80)
	if err != nil || !strings.Contains(out, "A & B <x> ©") {
		t.Fatalf("%q %v", out, err)
	}
}
