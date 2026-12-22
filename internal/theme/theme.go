// Package theme contains the shared terminal palette for CLI and TUI.
package theme

import (
	"fmt"
	"github.com/charmbracelet/lipgloss"
	"os"
)

type Palette struct{ Accent, Good, Muted, Warn, Error, Text, Background lipgloss.Color }

func Resolve(name string) (Palette, error) {
	if NoColor() {
		name = "plain"
	}
	switch name {
	case "", "red":
		return Palette{"#E63946", "#F1D4D6", "#9A9298", "#F2C94C", "#FF6470", "#F4EDF0", "#161216"}, nil
	case "classic":
		return Palette{"#7D56F4", "#04B575", "#929292", "#F2C94C", "#E63946", "#FFFFFF", "#181818"}, nil
	case "plain":
		return Palette{}, nil
	default:
		return Palette{}, fmt.Errorf("tema %q desconocido: usá red, classic o plain", name)
	}
}
func Current() Palette { p, _ := Resolve(os.Getenv("BLACKARCH_THEME")); return p }

// NoColor sigue no-color.org: NO_COLOR definida y no vacía desactiva el color.
// Es la única fuente de verdad para CLI, TUI y Markdown.
func NoColor() bool { return os.Getenv("NO_COLOR") != "" }

// IsPlain indica si el tema efectivo (flag/entorno y NO_COLOR) es "plain".
func IsPlain(name string) bool { return NoColor() || name == "plain" }
