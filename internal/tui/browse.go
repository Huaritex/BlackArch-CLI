package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// handleBrowseKey maneja el teclado en el modo de navegación de 3 paneles
// (fuera del modo de filtro, que captura el input como texto por separado).
func (m Model) handleBrowseKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.statusMsg = ""
	m.err = nil

	switch {
	case key.Matches(msg, keys.Back):
		return m, tea.Quit

	case key.Matches(msg, keys.Help):
		m.prevMode = m.mode
		m.mode = modeHelp
		return m, nil

	case key.Matches(msg, keys.Favorite):
		return m.toggleFavorite()

	case key.Matches(msg, keys.Install):
		return m.startInstallConfirm()

	case key.Matches(msg, keys.Ask):
		return m.startAsk()

	case key.Matches(msg, keys.Playbooks):
		return m.startPlaybooks()

	case key.Matches(msg, keys.Tab):
		if m.focus == focusCategories {
			m.focus = focusToolList
		} else {
			m.focus = focusCategories
		}
		return m, nil

	case key.Matches(msg, keys.Right):
		m.focus = focusToolList
		return m, nil

	case key.Matches(msg, keys.Left):
		m.focus = focusCategories
		return m, nil
	}

	if m.focus == focusCategories {
		return m.handleCategoriesKey(msg)
	}
	return m.handleToolListKey(msg)
}

func (m Model) handleCategoriesKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Up):
		if m.categoryIdx > 0 {
			m.categoryIdx--
			return m.reloadToolsForCategory()
		}
	case key.Matches(msg, keys.Down):
		if m.categoryIdx < len(m.categories)-1 {
			m.categoryIdx++
			return m.reloadToolsForCategory()
		}
	case key.Matches(msg, keys.Enter):
		m.focus = focusToolList
	}
	return m, nil
}

func (m Model) reloadToolsForCategory() (tea.Model, tea.Cmd) {
	m.query = ""
	m.searchInput.SetValue("")
	m.toolIdx = 0

	cat, ok := m.selectedCategory()
	if !ok {
		return m, nil
	}
	return m, loadToolsCmd(m.ctx, m.db, cat.Name, "")
}

func (m Model) handleToolListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Up):
		if m.toolIdx > 0 {
			m.toolIdx--
		}
	case key.Matches(msg, keys.Down):
		if m.toolIdx < len(m.tools)-1 {
			m.toolIdx++
		}
	case key.Matches(msg, keys.Filter):
		m.prevMode = m.mode
		m.mode = modeFilter
		m.searchInput.SetValue(m.query)
		m.searchInput.CursorEnd()
		return m, m.searchInput.Focus()
	case key.Matches(msg, keys.Enter):
		if _, ok := m.selectedTool(); ok {
			return m.openDetail()
		}
	}
	return m, nil
}

// handleFilterKey maneja el teclado mientras el input de filtro está
// activo: Up/Down siguen moviendo la selección (estilo fzf) y el resto de
// las teclas van al textinput, incluidas letras que también son atajos en
// otros modos (f, i, q), ya que acá son texto de búsqueda válido.
func (m Model) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "enter":
		m.mode = modeBrowse
		m.searchInput.Blur()
		if q := strings.TrimSpace(m.query); q != "" {
			if err := m.db.AddSearchHistory(m.ctx, q); err == nil {
				m.searchHistory = prependHistory(m.searchHistory, q)
			}
		}
		return m, nil
	case "up":
		if m.toolIdx > 0 {
			m.toolIdx--
		}
		return m, nil
	case "down":
		if m.toolIdx < len(m.tools)-1 {
			m.toolIdx++
		}
		return m, nil
	}

	var cmd tea.Cmd
	m.searchInput, cmd = m.searchInput.Update(msg)

	newQuery := m.searchInput.Value()
	if newQuery == m.query {
		return m, cmd
	}
	m.query = newQuery

	cat, ok := m.selectedCategory()
	if !ok {
		return m, cmd
	}
	return m, tea.Batch(cmd, loadToolsCmd(m.ctx, m.db, cat.Name, m.query))
}

// filterSuggestions devuelve hasta 4 queries del historial de búsqueda que
// contengan el texto actual del filtro (case-insensitive), usadas como
// autocompletado simple mientras se escribe en modeFilter.
func (m Model) filterSuggestions() []string {
	q := strings.ToLower(strings.TrimSpace(m.query))
	if q == "" {
		return nil
	}

	var suggestions []string
	for _, h := range m.searchHistory {
		if h == m.query {
			continue
		}
		if strings.Contains(strings.ToLower(h), q) {
			suggestions = append(suggestions, h)
		}
		if len(suggestions) >= 4 {
			break
		}
	}
	return suggestions
}

// prependHistory mueve query al frente de history (sin duplicarla) y
// recorta el resultado a searchHistoryLimit, para reflejar de inmediato en
// memoria una búsqueda recién registrada sin esperar un recarga async.
func prependHistory(history []string, query string) []string {
	updated := make([]string, 0, len(history)+1)
	updated = append(updated, query)
	for _, h := range history {
		if h != query {
			updated = append(updated, h)
		}
	}
	if len(updated) > searchHistoryLimit {
		updated = updated[:searchHistoryLimit]
	}
	return updated
}

func (m Model) viewBrowse() string {
	panels := lipgloss.JoinHorizontal(lipgloss.Top,
		m.categoriesPanelView(),
		m.toolsPanelView(),
		m.previewPanelView(),
	)
	return lipgloss.JoinVertical(lipgloss.Left, panels, m.statusBarView())
}

func (m Model) categoriesPanelView() string {
	w := m.categoriesWidth()
	h := m.panelHeight()

	title := panelTitleStyle.Render("Categorías")
	rowsHeight := max(1, h-1)

	var lines []string
	start, end := visibleWindow(len(m.categories), rowsHeight, m.categoryIdx)
	for i := start; i < end; i++ {
		c := m.categories[i]
		label := truncate(fmt.Sprintf("%s (%d)", c.Name, c.ToolCount), max(1, w-2))
		if i == m.categoryIdx {
			label = selectedRowStyle.Width(w).Render(label)
		}
		lines = append(lines, label)
	}

	content := lipgloss.JoinVertical(lipgloss.Left, append([]string{title}, lines...)...)
	active := m.focus == focusCategories
	return panelBorder(active).Width(w).Height(h).Padding(0, 1).Render(content)
}

func (m Model) toolsPanelView() string {
	w := m.centralWidth()
	h := m.panelHeight()

	var searchLine string
	var suggestLine string
	switch {
	case m.mode == modeFilter:
		searchLine = m.searchInput.View()
		if s := m.filterSuggestions(); len(s) > 0 {
			suggestLine = mutedStyle.Render("sugerencias: " + strings.Join(s, ", "))
		}
	case m.query != "":
		searchLine = mutedStyle.Render("/ " + m.query)
	default:
		searchLine = mutedStyle.Render("/ para filtrar")
	}

	title := panelTitleStyle.Render(fmt.Sprintf("Herramientas (%d)", len(m.tools)))
	header := []string{title, searchLine}
	if suggestLine != "" {
		header = append(header, suggestLine)
	}
	rowsHeight := max(1, h-len(header))

	var lines []string
	if len(m.tools) == 0 {
		lines = append(lines, mutedStyle.Render("Sin resultados."))
	}
	start, end := visibleWindow(len(m.tools), rowsHeight, m.toolIdx)
	for i := start; i < end; i++ {
		t := m.tools[i]
		star := "  "
		if m.favorites[t.Name] {
			star = favoriteStyle.Render("★ ")
		}
		label := star + truncate(t.Name, max(1, w-6))
		if i == m.toolIdx {
			label = selectedRowStyle.Width(w).Render(label)
		}
		lines = append(lines, label)
	}

	content := lipgloss.JoinVertical(lipgloss.Left, append(header, lines...)...)
	active := m.focus == focusToolList
	return panelBorder(active).Width(w).Height(h).Padding(0, 1).Render(content)
}

func (m Model) previewPanelView() string {
	w := m.previewWidth()
	h := m.panelHeight()

	title := panelTitleStyle.Render("Preview")

	tool, ok := m.selectedTool()
	if !ok {
		content := lipgloss.JoinVertical(lipgloss.Left, title, "", mutedStyle.Render("No hay herramientas en esta categoría."))
		return panelBorder(false).Width(w).Height(h).Padding(0, 1).Render(content)
	}

	favMark := ""
	if m.favorites[tool.Name] {
		favMark = " " + favoriteStyle.Render("★ favorito")
	}

	descStyle := lipgloss.NewStyle().Width(max(1, w-2))

	lines := []string{
		title,
		"",
		titleStyle.Render(textsafe.Sanitize(tool.Name)) + favMark,
		labelStyle.Render("Categoría:") + " " + textsafe.Sanitize(tool.Category),
		labelStyle.Render("Versión:") + " " + toolVersionLabel(tool),
		labelStyle.Render("Repositorio:") + " " + toolRepoLabel(tool),
		labelStyle.Render("Fuente:") + " " + truncate(textsafe.Sanitize(tool.Homepage), max(1, w-4)),
		"",
		descStyle.Render(textsafe.Sanitize(tool.Description)),
	}

	content := lipgloss.JoinVertical(lipgloss.Left, lines...)
	return panelBorder(false).Width(w).Height(h).Padding(0, 1).Render(content)
}

func (m Model) statusBarView() string {
	return lipgloss.NewStyle().MaxWidth(max(1, m.width)).Render(m.statusBarText())
}

// statusBarText elige el texto según el espacio: el MaxWidth de statusBarView
// evita que una línea larga se parta en la terminal y desplace los paneles.
func (m Model) statusBarText() string {
	if m.err != nil {
		return errorStyle.Render("Error: " + textsafe.Sanitize(m.err.Error()))
	}
	if m.statusMsg != "" {
		return statusBarStyle.Render(m.statusMsg)
	}

	compact := m.width < 100
	if m.focus == focusCategories {
		if compact {
			return statusBarStyle.Render("↑↓ categorías · tab herramientas · i instalar · a preguntar · ? ayuda · q salir")
		}
		return statusBarStyle.Render("↑/k ↓/j categorías · tab/→ herramientas · f favorito · i instalar · a preguntar · p playbooks · ? ayuda · q salir")
	}
	if compact {
		return statusBarStyle.Render("↑↓ mover · / filtrar · enter abrir · i instalar · a preguntar · ? ayuda · q salir")
	}
	return statusBarStyle.Render("↑/k ↓/j mover · / filtrar · enter abrir · tab/← categorías · f favorito · i instalar · a preguntar · p playbooks · ? ayuda · q salir")
}

func toolRepoLabel(tool store.Tool) string {
	if tool.Origin == store.OriginArch {
		return "repos oficiales de Arch"
	}
	return "BlackArch"
}

func toolVersionLabel(tool store.Tool) string {
	if tool.Version == "" {
		return "la que indique pacman"
	}
	return textsafe.Sanitize(tool.Version)
}
