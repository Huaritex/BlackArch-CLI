package render

import (
	"fmt"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/glamour/styles"
)

// defaultWidth se usa cuando el ancho de la terminal no puede determinarse
// (ej. stdout no es una TTY).
const defaultWidth = 80

// Markdown renderiza content (Markdown) para terminal con el estilo dark de
// Glamour, ajustado a width columnas. Si width <= 0 usa defaultWidth.
func Markdown(content string, width int) (string, error) {
	if width <= 0 {
		width = defaultWidth
	}

	renderer, err := glamour.NewTermRenderer(
		glamour.WithStandardStyle(styles.DarkStyle),
		glamour.WithWordWrap(width),
	)
	if err != nil {
		return "", fmt.Errorf("render: crear renderer de markdown: %w", err)
	}

	out, err := renderer.Render(content)
	if err != nil {
		return "", fmt.Errorf("render: renderizar markdown: %w", err)
	}

	return out, nil
}
