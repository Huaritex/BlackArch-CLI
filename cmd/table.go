package cmd

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/huaritex/blackarch-cli/internal/theme"
)

const descriptionMaxLen = 60

var (
	tableHeaderStyle = lipgloss.NewStyle().Bold(true).Foreground(theme.Current().Accent)
	tableBorderColor = theme.Current().Accent
)

// newTable arma una tabla Lipgloss con el estilo común de la CLI: bordes
// redondeados, encabezados en negrita y una fila por elemento.
func newTable(headers []string, rows [][]string) *table.Table {
	return table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(lipgloss.NewStyle().Foreground(tableBorderColor)).
		Headers(headers...).
		Rows(rows...).
		StyleFunc(func(row, col int) lipgloss.Style {
			if row == table.HeaderRow {
				return tableHeaderStyle.Padding(0, 1)
			}
			return lipgloss.NewStyle().Padding(0, 1)
		})
}

// truncate acorta s a maxLen runas, agregando "…" si fue recortado.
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

func applyTheme(p theme.Palette) {
	cliPalette = p
	tableHeaderStyle = tableHeaderStyle.Foreground(p.Accent)
	tableBorderColor = p.Accent
	playbookTitleStyle = playbookTitleStyle.Foreground(p.Good)
	aiWarningStyle = aiWarningStyle.Foreground(p.Background).Background(p.Warn)
}

var cliPalette = theme.Current()
