package render

import (
	"html"
	"regexp"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var (
	charReference = regexp.MustCompile(`&(#[0-9]+|#[xX][0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]*);`)
	sgrSequence   = regexp.MustCompile("\x1b\\[[0-9;]*m")
)

// neutralizeReferences resuelve antes que goldmark las referencias de carácter
// que decodificarían a un control o a un invisible: el texto llega saneado,
// pero "&#27;" solo se convierte en ESC al renderizar. Repite porque quitar
// una puede formar otra ("&#2&#27;7;").
func neutralizeReferences(s string) string {
	for {
		out := charReference.ReplaceAllStringFunc(s, func(ref string) string {
			decoded := html.UnescapeString(ref)
			if clean := textsafe.Sanitize(decoded); clean != decoded {
				return clean
			}
			return ref
		})
		if out == s {
			return out
		}
		s = out
	}
}

// onlyStyles deja pasar de la salida de Glamour solo las secuencias de color y
// estilo; es la segunda barrera si algo más decodificara a un control.
func onlyStyles(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range sgrSequence.FindAllStringIndex(s, -1) {
		b.WriteString(textsafe.Sanitize(s[last:m[0]]))
		b.WriteString(s[m[0]:m[1]])
		last = m[1]
	}
	b.WriteString(textsafe.Sanitize(s[last:]))
	return b.String()
}
