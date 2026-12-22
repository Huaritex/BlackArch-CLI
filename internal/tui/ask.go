package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// handleAskInputKey maneja el teclado en el prompt de consulta del
// asistente (modeAsk): enter dispara la consulta de forma asíncrona (ver
// askCmd), esc cancela y vuelve a la vista anterior, y el resto del input
// (incluidas letras que también son atajos en otros modos, como en el
// filtro) va al textinput como texto de la consulta.
func (m Model) handleAskInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		query := strings.TrimSpace(m.askInput.Value())
		if query == "" {
			return m, nil
		}
		m.askQuery = query
		m.askInput.Blur()
		m.mode = modeAskResults
		m.loadingAsk = true
		m.askErr = nil
		m.askResults = nil
		m.askIdx = 0
		if m.askCancel != nil {
			m.askCancel()
		}
		ctx, cancel := context.WithCancel(m.ctx)
		m.askCancel = cancel
		m.askRequest++
		requestID := m.askRequest
		request := askCmd(ctx, m.db, query)
		if m.localAssist != nil {
			request = func() tea.Msg {
				recs, source, err := m.localAssist(ctx, query)
				return askResultMsg{results: recs, source: source, err: err}
			}
		}
		return m, tea.Batch(func() tea.Msg {
			result := request().(askResultMsg)
			result.request = requestID
			return result
		}, m.spinner.Tick)
	case "esc":
		m.askInput.SetValue("")
		m.askInput.Blur()
		m.mode = m.prevMode
		return m, nil
	}

	var cmd tea.Cmd
	m.askInput, cmd = m.askInput.Update(msg)
	return m, cmd
}

func (m Model) viewAsk() string {
	lines := []string{
		titleStyle.Render("Preguntar al asistente"),
		"",
		mutedStyle.Render("Describí en lenguaje natural qué querés hacer."),
		"",
		m.askInput.View(),
		"",
		mutedStyle.Render("[enter] preguntar     [esc] cancelar"),
	}

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	box := lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(colorAccent).
		Padding(1, 4).
		Render(content)

	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// handleAskResultsKey maneja el teclado en la vista de resultados del
// asistente (modeAskResults): mientras carga solo se puede salir; ya con
// resultados, 'f' e 'i' funcionan igual que en browse/detalle sobre la
// herramienta resaltada, y enter abre su detalle (ver openDetailFor).
func (m Model) handleAskResultsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Back):
		if m.askCancel != nil {
			m.askCancel()
			m.askCancel = nil
			m.askRequest++
		}
		m.loadingAsk = false
		m.mode = m.prevMode
		return m, nil
	case key.Matches(msg, keys.Help):
		m.prevMode = m.mode
		m.mode = modeHelp
		return m, nil
	}

	if m.loadingAsk {
		return m, nil
	}

	switch {
	case key.Matches(msg, keys.Up):
		if m.askIdx > 0 {
			m.askIdx--
		}
	case key.Matches(msg, keys.Down):
		if m.askIdx < len(m.askResults)-1 {
			m.askIdx++
		}
	case key.Matches(msg, keys.Enter):
		if tool, ok := m.selectedAskResult(); ok {
			return m.openDetailFor(tool)
		}
	case key.Matches(msg, keys.Favorite):
		return m.toggleFavorite()
	case key.Matches(msg, keys.Install):
		return m.startInstallConfirm()
	}
	return m, nil
}

func (m Model) viewAskResults() string {
	header := lipgloss.JoinVertical(lipgloss.Left,
		titleStyle.Render("Asistente"),
		labelStyle.Render("Consulta:")+" "+textsafe.Sanitize(m.askQuery),
	)

	sections := []string{header, ""}
	if !m.loadingAsk && m.askSource != "" {
		sections = append(sections, mutedStyle.Render(textsafe.Sanitize(m.askSource)), "")
	}

	switch {
	case m.loadingAsk:
		sections = append(sections, "  "+m.spinner.View()+" Pensando...", "")
	case m.askErr != nil:
		sections = append(sections, errorStyle.Render("Error: "+textsafe.Sanitize(m.askErr.Error())), "")
	case len(m.askResults) == 0:
		sections = append(sections,
			mutedStyle.Render("No encontré herramientas del catálogo local relacionadas con esa consulta."),
			mutedStyle.Render("Probá con otras palabras, o '/' en el browse para una búsqueda más amplia."),
			"")
	default:
		if m.askFromAI {
			sections = append(sections, aiWarningStyle.Render(assist.Warning), "")
		} else if m.askAIFailure != "" {
			sections = append(sections, errorStyle.Render("El proveedor de IA falló ("+m.askAIFailure+"); coincidencias por texto sin ranking."), "")
		} else if m.askSource == "" {
			sections = append(sections, mutedStyle.Render("Coincidencias por búsqueda de texto (sin ranking por IA); configurá OPENROUTER_API_KEY y OPENROUTER_MODEL para sugerencias justificadas."), "")
		}
		sections = append(sections, m.askResultsListView(), "")
	}

	footer := statusBarStyle.Render("↑/↓ mover · enter detalle · f favorito · i instalar · esc/q volver · ? ayuda")
	if m.statusMsg != "" {
		footer = mutedStyle.Render(m.statusMsg) + "\n" + footer
	}
	sections = append(sections, footer)

	return ansi.Wrap(lipgloss.JoinVertical(lipgloss.Left, sections...), max(1, m.width), "")
}

// askResultsListView renderiza la lista navegable de recomendaciones, con la
// misma convención visual que el panel central de browse (estrella de
// favorito, fila resaltada en la selección actual).
func (m Model) askResultsListView() string {
	nameW, catW := 24, 18
	reasonW := max(10, m.width-nameW-catW-8)

	var lines []string
	for i, rec := range m.askResults {
		star := "  "
		if m.favorites[rec.Tool.Name] {
			star = favoriteStyle.Render("★ ")
		}
		reason := textsafe.Sanitize(rec.Reason)
		if reason == "" {
			reason = "—"
		}
		row := fmt.Sprintf("%s%-*s %-*s %s", star, nameW, truncate(rec.Tool.Name, nameW), catW, truncate(textsafe.Sanitize(rec.Tool.Category), catW), truncate(reason, reasonW))
		if i == m.askIdx {
			row = selectedRowStyle.Width(max(1, m.width-4)).Render(row)
		}
		lines = append(lines, row)
	}
	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}
