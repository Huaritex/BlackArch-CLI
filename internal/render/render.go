package render

import (
	"fmt"
	"os"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/glamour/styles"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/theme"
)

// defaultWidth se usa cuando el ancho de la terminal no puede determinarse
// (ej. stdout no es una TTY).
const defaultWidth = 80

// Markdown renderiza content (Markdown) para terminal con el estilo dark de
// Glamour, ajustado a width columnas. Si width <= 0 usa defaultWidth.
func Markdown(content string, width int) (string, error) {
	return markdown(content, width, colorDisabled())
}

// PlainMarkdown renderiza sin ningún escape, para pipes y archivos.
func PlainMarkdown(content string, width int) (string, error) {
	return markdown(content, width, true)
}

func markdown(content string, width int, plain bool) (string, error) {
	if width <= 0 {
		width = defaultWidth
	}

	style := styles.DarkStyle
	if plain {
		style = styles.NoTTYStyle
	}
	renderer, err := glamour.NewTermRenderer(
		glamour.WithStandardStyle(style),
		glamour.WithWordWrap(width),
	)
	if err != nil {
		return "", fmt.Errorf("render: crear renderer de markdown: %w", err)
	}

	out, err := renderer.Render(neutralizeReferences(content))
	if err != nil {
		return "", fmt.Errorf("render: renderizar markdown: %w", err)
	}

	if plain {
		return textsafe.Sanitize(out), nil
	}
	return onlyStyles(out), nil
}

// colorDisabled respeta NO_COLOR (no vacío, según no-color.org) y el tema
// "plain" de BLACKARCH_THEME.
func colorDisabled() bool {
	return forcePlain || theme.IsPlain(os.Getenv("BLACKARCH_THEME"))
}

var forcePlain bool

// SetPlain fuerza salida sin color (lo usa --theme plain, que no pasa por el
// entorno).
func SetPlain(v bool) { forcePlain = v }
