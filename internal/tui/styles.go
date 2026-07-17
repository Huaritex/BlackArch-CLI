package tui

import "github.com/charmbracelet/lipgloss"

// Paleta consistente con el resto de la CLI (cmd/root.go, cmd/show.go,
// cmd/table.go).
var (
	colorAccent = lipgloss.Color("#7D56F4")
	colorGood   = lipgloss.Color("#04B575")
	colorMuted  = lipgloss.Color("#626262")
	colorWarn   = lipgloss.Color("#F2C94C")
	colorError  = lipgloss.Color("#E63946")
)

var (
	panelTitleStyle  = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	titleStyle       = lipgloss.NewStyle().Bold(true).Foreground(colorGood)
	selectedRowStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(colorAccent)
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
	return lipgloss.NewStyle().BorderStyle(lipgloss.RoundedBorder()).BorderForeground(color)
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
