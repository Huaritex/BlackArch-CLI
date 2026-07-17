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

	lines := []string{titleStyle.Render("Atajos de teclado"), ""}
	for _, entry := range helpEntries() {
		lines = append(lines, keyStyle.Render(entry[0])+"  "+entry[1])
	}
	lines = append(lines, "", mutedStyle.Render("Presioná esc, q o ? para volver."))

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	box := lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(colorAccent).
		Padding(1, 3).
		Render(content)

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// handleConfirmInstallKey resuelve el diálogo de confirmación de 'i': si
// pacman no está disponible, sólo permite volver; si lo está, todo el
// input (salvo enter/esc/q) se delega al textinput de contraseña de sudo, y
// enter arranca la instalación real (ver startInstallCmd en commands.go),
// pasando a modeInstall.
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
		password := m.installPassword.Value()
		m.installPassword.SetValue("")
		m.installPassword.Blur()

		m.mode = modeInstall
		m.installRunning = true
		m.installDone = false
		m.installErr = nil
		m.installOutput = nil
		m.installViewport.SetContent("")
		m.installViewport.GotoTop()

		if len(m.installTargets) > 0 {
			return m, tea.Batch(startBatchInstallCmd(m.installTargets, password), m.spinner.Tick)
		}
		return m, tea.Batch(startInstallCmd(m.installTarget, password), m.spinner.Tick)
	case "esc", "q":
		m.installPassword.SetValue("")
		m.installPassword.Blur()
		m.mode = m.prevMode
		return m, nil
	}

	var cmd tea.Cmd
	m.installPassword, cmd = m.installPassword.Update(msg)
	return m, cmd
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
			m.installPassword.View(),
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
