package render

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// La entrada llega sin controles, pero Glamour aplica html.UnescapeString
// después de parsear: "&#27" (incluso ensamblado con formato, como
// "~~&#*27*~~") acaba siendo un ESC. Perseguir las referencias en el origen
// obliga a imitar al parser, así que se vigila la salida.

var sgrSequence = regexp.MustCompile("\x1b\\[[0-9;]*m")

// reset es lo único que Glamour emite con el estilo sin color.
const reset = "\x1b[0m"

// stripControls quita controles e invisibles, salvo \n y \t. Descarta solo el
// carácter: el resto de una secuencia queda como texto visible, sin tragarse lo
// que la sigue.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || textsafe.IsInvisible(r)) {
			return -1
		}
		return r
	}, s)
}

// onlyStyles deja de la salida con color solo las secuencias de estilo.
func onlyStyles(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range sgrSequence.FindAllStringIndex(s, -1) {
		b.WriteString(stripControls(s[last:m[0]]))
		b.WriteString(s[m[0]:m[1]])
		last = m[1]
	}
	b.WriteString(stripControls(s[last:]))
	return b.String()
}
