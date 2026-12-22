package tui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/internal/install"
)

func (m Model) handleHelpKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Help), key.Matches(msg, keys.Back):
		m.mode = m.prevMode
	}
	return m, nil
}

func (m Model) viewHelp() string {
	keyStyle := lipgloss.NewStyle().Bold(true).Foreground(colorAccent).Width(16)
	// El recuadro consume 4 columnas de borde/relleno horizontal más las 18 de
	// la columna de teclas; el resto es para el texto, que se parte en líneas.
	descWidth := max(20, min(100, m.width-8)-18)
	descStyle := lipgloss.NewStyle().Width(descWidth)

	lines := []string{titleStyle.Render("Atajos de teclado"),
		mutedStyle.Render("Guía · blackarch-cli quickstart"), ""}
	for _, entry := range helpEntries() {
		lines = append(lines, lipgloss.JoinHorizontal(lipgloss.Top, keyStyle.Render(entry[0]), "  ", descStyle.Render(entry[1])))
	}
	lines = append(lines, "", mutedStyle.Render("Presioná esc, q o ? para volver."))

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	box := lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(colorAccent).
		Padding(0, 2).
		Render(content)

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// handleConfirmInstallKey confirms the operation before yielding the terminal.
func (m Model) handleConfirmInstallKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if !install.Available() {
		switch msg.String() {
		case "esc", "q", "enter":
			m.mode = m.prevMode
		}
		return m, nil
	}
	switch msg.String() {
	case "enter":
		m.mode = modeInstall
		m.installRunning = true
		m.installDone = false
		m.installErr = nil
		m.installOutput = nil
		m.installViewport.SetContent("")
		names := m.installTargets
		if len(names) == 0 {
			names = []string{m.installTarget}
		}
		return m, startInstallCmd(m.ctx, names)
	case "esc", "q":
		m.mode = m.prevMode
	}
	return m, nil
}

func (m Model) viewConfirmInstall() string {
	lines := []string{
		titleStyle.Render("Confirmar instalación"),
		"",
		fmt.Sprintf("¿Instalar %s vía pacman?", m.installLabel()),
		"",
	}

	if !install.Available() {
		lines = append(lines,
			errorStyle.Render("pacman no está disponible en este sistema (¿no es Arch/BlackArch Linux?)."),
			"",
			mutedStyle.Render("[esc/q] volver"),
		)
	} else {
		lines = append(lines,
			mutedStyle.Render("sudo y pacman pedirán contraseña y confirmación en la terminal."),
			"",
			mutedStyle.Render("[enter] instalar     [esc/q] cancelar"),
		)
	}

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	box := lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(colorGood).
		Padding(1, 4).
		Render(content)

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}
