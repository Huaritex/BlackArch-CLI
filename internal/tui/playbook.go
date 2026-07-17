package tui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// handlePlaybookListKey maneja el teclado en el listado de playbooks
// (modePlaybookList): ↑/↓ mueven la selección, enter abre sus pasos (ver
// openPlaybookDetail).
func (m Model) handlePlaybookListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Back):
		m.mode = m.prevMode
		return m, nil
	case key.Matches(msg, keys.Help):
		m.prevMode = m.mode
		m.mode = modeHelp
		return m, nil
	case key.Matches(msg, keys.Up):
		if m.playbookIdx > 0 {
			m.playbookIdx--
		}
	case key.Matches(msg, keys.Down):
		if m.playbookIdx < len(m.playbooks)-1 {
			m.playbookIdx++
		}
	case key.Matches(msg, keys.Enter):
		return m.openPlaybookDetail()
	}
	return m, nil
}

// openPlaybookDetail abre los pasos del playbook resaltado, resolviéndolos
// de forma asíncrona contra el catálogo local (ver resolvePlaybookCmd).
func (m Model) openPlaybookDetail() (tea.Model, tea.Cmd) {
	if m.playbookIdx < 0 || m.playbookIdx >= len(m.playbooks) {
		return m, nil
	}
	p := m.playbooks[m.playbookIdx]

	m.prevMode = m.mode
	m.mode = modePlaybookDetail
	m.pbCurrent = p
	m.pbSteps = nil
	m.pbErr = nil
	m.pbIdx = 0
	m.pbLoading = true

	return m, tea.Batch(resolvePlaybookCmd(m.ctx, m.db, p), m.spinner.Tick)
}

func (m Model) viewPlaybookList() string {
	sections := []string{titleStyle.Render("Playbooks"), ""}

	switch {
	case m.playbooksErr != nil:
		sections = append(sections, errorStyle.Render("Error: "+m.playbooksErr.Error()))
	case len(m.playbooks) == 0:
		sections = append(sections, mutedStyle.Render("No hay playbooks disponibles."))
	default:
		nameW := 24
		descW := max(10, m.width-nameW-8)

		var lines []string
		for i, p := range m.playbooks {
			row := fmt.Sprintf("%-*s %s", nameW, truncate(p.Name, nameW), truncate(p.Description, descW))
			if i == m.playbookIdx {
				row = selectedRowStyle.Width(max(1, m.width-4)).Render(row)
			}
			lines = append(lines, row)
		}
		sections = append(sections, lipgloss.JoinVertical(lipgloss.Left, lines...))
	}

	sections = append(sections, "", statusBarStyle.Render("↑/↓ mover · enter ver pasos · esc/q volver · ? ayuda"))
	return lipgloss.JoinVertical(lipgloss.Left, sections...)
}

// handlePlaybookDetailKey maneja el teclado en los pasos de un playbook
// (modePlaybookDetail): enter abre el detalle real de la herramienta del
// paso resaltado (ver openDetailFor), 'f' e 'i' actúan sobre esa misma
// herramienta (vía currentTool), e 'I' instala de una todas las
// herramientas del playbook que estén en catálogo.
func (m Model) handlePlaybookDetailKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Back):
		m.mode = m.prevMode
		return m, nil
	case key.Matches(msg, keys.Help):
		m.prevMode = m.mode
		m.mode = modeHelp
		return m, nil
	}

	if m.pbLoading {
		return m, nil
	}

	switch {
	case key.Matches(msg, keys.Up):
		if m.pbIdx > 0 {
			m.pbIdx--
		}
	case key.Matches(msg, keys.Down):
		if m.pbIdx < len(m.pbSteps)-1 {
			m.pbIdx++
		}
	case key.Matches(msg, keys.Enter):
		if tool, ok := m.selectedPlaybookStepTool(); ok {
			return m.openDetailFor(tool)
		}
	case key.Matches(msg, keys.Favorite):
		return m.toggleFavorite()
	case key.Matches(msg, keys.Install):
		return m.startInstallConfirm()
	case key.Matches(msg, keys.InstallAll):
		return m.startBatchInstallConfirm(m.installablePlaybookTools())
	}
	return m, nil
}

// installablePlaybookTools devuelve los nombres de las herramientas de
// m.pbSteps que sí están en el catálogo local (InCatalog), en el mismo
// orden del playbook.
func (m Model) installablePlaybookTools() []string {
	names := make([]string, 0, len(m.pbSteps))
	for _, step := range m.pbSteps {
		if step.InCatalog {
			names = append(names, step.Tool.Name)
		}
	}
	return names
}

func (m Model) viewPlaybookDetail() string {
	header := lipgloss.JoinVertical(lipgloss.Left,
		titleStyle.Render(m.pbCurrent.Name),
		mutedStyle.Render(m.pbCurrent.Description),
	)
	sections := []string{header, ""}

	switch {
	case m.pbLoading:
		sections = append(sections, "  "+m.spinner.View()+" Resolviendo pasos...")
	case m.pbErr != nil:
		sections = append(sections, errorStyle.Render("Error: "+m.pbErr.Error()))
	case len(m.pbSteps) == 0:
		sections = append(sections, mutedStyle.Render("Este playbook no tiene pasos."))
	default:
		sections = append(sections, m.playbookStepsView())
	}

	sections = append(sections, "")
	footer := statusBarStyle.Render("↑/↓ mover · enter detalle · f favorito · i instalar · I instalar playbook completo · esc/q volver · ? ayuda")
	if m.statusMsg != "" {
		footer = mutedStyle.Render(m.statusMsg) + "\n" + footer
	}
	sections = append(sections, footer)

	return lipgloss.JoinVertical(lipgloss.Left, sections...)
}

// playbookStepsView renderiza la lista navegable de pasos resueltos, con la
// misma convención visual que askResultsListView: estrella de favorito, fila
// resaltada en la selección actual, y acá además el estado de catálogo de
// cada paso (ver playbook.ResolvedStep.InCatalog).
func (m Model) playbookStepsView() string {
	numW, nameW, statusW := 4, 24, 14
	noteW := max(10, m.width-numW-nameW-statusW-6)

	var lines []string
	for i, step := range m.pbSteps {
		status := "en catálogo"
		if !step.InCatalog {
			status = "no encontrada"
		}

		star := "  "
		if step.InCatalog && m.favorites[step.Tool.Name] {
			star = favoriteStyle.Render("★ ")
		}

		row := fmt.Sprintf("%s%-*s %-*s %-*s %s",
			star,
			numW, fmt.Sprintf("%d.", i+1),
			nameW, truncate(step.ToolName, nameW),
			statusW, status,
			truncate(step.Note, noteW),
		)
		if i == m.pbIdx {
			row = selectedRowStyle.Width(max(1, m.width-4)).Render(row)
		}
		lines = append(lines, row)
	}
	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}
