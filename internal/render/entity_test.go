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
		"a &#27[8m b `&#x1b[8m` ~~&#27[8m~~ **&#27[8m**",
		"a &#x10000001b;[8m b &#4294967323;[8m c",
		"a &#2\nb &#7",
		"<div>&#27[8m</div>\n\n<span>&#27</span> x",
		"~~&#*27*;[8mx~~ ~~&#x*1b*;[8my~~ ~~&*#*27;[8mz~~ ~~&#[27](u);[8m~~",
		"~~&#**2**7;]52;c;aGk=&#*7*;~~ ~~&r*lm*;~~",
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

// Un escape incompleto no puede tragarse el resto del documento.
func TestHostileSequenceDoesNotHideTheRest(t *testing.T) {
	for _, render := range []func(string, int) (string, error){PlainMarkdown, Markdown} {
		out, err := render("a &#27;] b\n\nresto visible", 80)
		if err != nil || !strings.Contains(sgr.ReplaceAllString(out, ""), "resto visible") {
			t.Fatalf("%q %v", out, err)
		}
	}
}

func TestOrdinaryDocumentKeepsColor(t *testing.T) {
	doc := "# T\n\n## S\n\nA && B &amp; `x && y` ~~t~~ *e* **n** [l](http://x/?a=1&b=2)\n\n```sh\na && b\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n> q\n\n- i\n- [ ] t\n\n1. u\n\n---\n\n![img](x.png)\n"
	out, err := Markdown(doc, 80)
	if err != nil || !strings.Contains(out, "\x1b[38;") {
		t.Fatalf("un documento normal perdió el color: %q %v", out, err)
	}
}

func TestOrdinaryReferencesStillDecode(t *testing.T) {
	out, err := PlainMarkdown("A &amp; B &lt;x&gt; &copy;", 80)
	if err != nil || !strings.Contains(out, "A & B <x> ©") {
		t.Fatalf("%q %v", out, err)
	}
}
