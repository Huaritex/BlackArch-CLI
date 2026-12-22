package render

import (
	"html"
	"regexp"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var (
	// Misma gramática que html.UnescapeString, que es quien decodifica en
	// Glamour: en las numéricas el ";" es opcional.
	charReference = regexp.MustCompile(`&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[a-zA-Z][a-zA-Z0-9]*;)`)
	sgrSequence   = regexp.MustCompile("\x1b\\[[0-9;]*m")
)

// neutralizeReferences sustituye las referencias de carácter que Glamour
// decodificaría a un control o a un invisible: el texto llega saneado, pero
// "&#27" solo se convierte en ESC al renderizar. El sustituto nunca es vacío,
// así que quitar una referencia no puede formar otra y basta una pasada.
func neutralizeReferences(s string) string {
	return charReference.ReplaceAllStringFunc(s, func(ref string) string {
		probe := ref
		// UnescapeString ignora "&#2" si no hay nada detrás.
		if !strings.HasSuffix(probe, ";") {
			probe += ";"
		}
		decoded := html.UnescapeString(probe)
		clean := textsafe.Sanitize(decoded)
		switch {
		case clean == decoded:
			return ref
		case clean == "":
			return "\uFFFD"
		}
		return clean
	})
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
