package tui

import "github.com/charmbracelet/lipgloss"
import "github.com/huaritex/blackarch-cli/internal/theme"

// Paleta consistente con el resto de la CLI (cmd/root.go, cmd/show.go,
// cmd/table.go).
var (
	palette     = theme.Current()
	colorAccent = palette.Accent
	colorGood   = palette.Good
	colorMuted  = palette.Muted
	colorWarn   = palette.Warn
	colorError  = palette.Error
)

var (
	panelTitleStyle  = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	titleStyle       = lipgloss.NewStyle().Bold(true).Foreground(colorGood)
	selectedRowStyle = lipgloss.NewStyle().Bold(true).Foreground(palette.Text).Background(colorAccent)
	mutedStyle       = lipgloss.NewStyle().Foreground(colorMuted)
	statusBarStyle   = lipgloss.NewStyle().Foreground(colorMuted)
	favoriteStyle    = lipgloss.NewStyle().Foreground(colorWarn)
	errorStyle       = lipgloss.NewStyle().Foreground(colorError)
	labelStyle       = lipgloss.NewStyle().Bold(true).Foreground(colorAccent).Width(12)
	// aiWarningStyle resalta docs.AIGeneratedWarning como un banner
	// imposible de pasar por alto, a diferencia del footer chico usado para
	// otros avisos (ver detailWarning en viewDetail).
	aiWarningStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#1A1A1A")).Background(colorWarn).Padding(0, 1)
)

// panelBorder devuelve el estilo de borde de un panel, resaltado en
// colorAccent cuando el panel tiene el foco.
func panelBorder(active bool) lipgloss.Style {
	color := colorMuted
	if active {
		color = colorAccent
	}
	return lipgloss.NewStyle().Foreground(palette.Text).Background(palette.Background).BorderStyle(lipgloss.RoundedBorder()).BorderForeground(color)
}

// truncate acorta s a maxLen runas, agregando "…" si fue recortado. maxLen
// menor a 1 siempre devuelve "…".
func truncate(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 1 {
		return "…"
	}
	return string(runes[:maxLen-1]) + "…"
}

// visibleWindow calcula el rango [start, end) de un slice de tamaño total
// que debe mostrarse en una ventana de height líneas, manteniendo selected
// visible (centrado cuando es posible).
func visibleWindow(total, height, selected int) (start, end int) {
	if height <= 0 || total <= height {
		return 0, total
	}

	start = selected - height/2
	if start < 0 {
		start = 0
	}
	end = start + height
	if end > total {
		end = total
		start = end - height
		if start < 0 {
			start = 0
		}
	}
	return start, end
}

// ApplyTheme updates the styles before starting a TUI program.
func ApplyTheme(p theme.Palette) {
	palette = p
	colorAccent = p.Accent
	colorGood = p.Good
	colorMuted = p.Muted
	colorWarn = p.Warn
	colorError = p.Error
	panelTitleStyle = panelTitleStyle.Foreground(p.Accent)
	titleStyle = titleStyle.Foreground(p.Good)
	selectedRowStyle = selectedRowStyle.Foreground(p.Text).Background(p.Accent)
	mutedStyle = mutedStyle.Foreground(p.Muted)
	statusBarStyle = statusBarStyle.Foreground(p.Muted).Background(p.Background)
	favoriteStyle = favoriteStyle.Foreground(p.Warn)
	errorStyle = errorStyle.Foreground(p.Error)
	labelStyle = labelStyle.Foreground(p.Accent)
	aiWarningStyle = aiWarningStyle.Foreground(p.Background).Background(p.Warn)
}
