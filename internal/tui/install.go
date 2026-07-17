package tui

import (
	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// handleInstallKey maneja el teclado en el panel de instalación: mientras
// el subproceso está corriendo no se puede salir (para no dejarlo huérfano
// sin feedback); el resto de las teclas hacen scroll sobre el viewport de
// output.
func (m Model) handleInstallKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if key.Matches(msg, keys.Back) {
		if m.installRunning {
			return m, nil
		}
		m.mode = modeBrowse
		return m, nil
	}

	var cmd tea.Cmd
	m.installViewport, cmd = m.installViewport.Update(msg)
	return m, cmd
}

func (m Model) viewInstall() string {
	header := titleStyle.Render("Instalación: " + m.installTarget)

	status := m.spinner.View() + " Instalando " + m.installTarget + "..."
	footer := statusBarStyle.Render("↑/↓ pgup/pgdn scroll")
	if m.installDone {
		if m.installErr != nil {
			status = errorStyle.Render("Error: " + m.installErr.Error())
		} else {
			status = titleStyle.Render(m.installTarget + " instalado correctamente.")
		}
		footer = statusBarStyle.Render("↑/↓ pgup/pgdn scroll · esc/q volver")
	}

	return lipgloss.JoinVertical(lipgloss.Left, header, "", m.installViewport.View(), "", status, footer)
}
