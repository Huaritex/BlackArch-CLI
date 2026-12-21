package tui

import (
	"fmt"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/internal/docs"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// handleDetailKey maneja el teclado en la vista de detalle full-screen: 'f'
// e 'i' funcionan igual que en browse, esc/q vuelven a la vista desde la que
// se abrió el detalle (browse o los resultados del asistente, ver
// openDetailFor), y cualquier otra tecla (mientras no esté cargando) se
// delega al viewport para hacer scroll.
func (m Model) handleDetailKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch {
	case key.Matches(msg, keys.Back):
		m.mode = m.prevMode
		return m, nil
	case key.Matches(msg, keys.Help):
		m.prevMode = m.mode
		m.mode = modeHelp
		return m, nil
	case key.Matches(msg, keys.Favorite):
		return m.toggleFavorite()
	case key.Matches(msg, keys.Install):
		return m.startInstallConfirm()
	}

	if m.loadingDoc {
		return m, nil
	}

	var cmd tea.Cmd
	m.detailBody, cmd = m.detailBody.Update(msg)
	return m, cmd
}

// aiWarningBlockHeight es la altura en líneas que ocupa el banner de aviso
// de documentación generada por IA dentro de viewDetail, incluida la línea
// en blanco que lo separa del cuerpo. detailBodySize la descuenta de la
// altura del viewport cuando el banner va a mostrarse, para que el total de
// líneas renderizadas no exceda m.height.
func aiWarningBlockHeight() int {
	return lipgloss.Height(aiWarningStyle.Render(docs.AIGeneratedWarning)) + 1
}

// detailBodySize devuelve las dimensiones que debe tener detailBody: las de
// detailSize(), descontando aiWarningBlockHeight cuando corresponde mostrar
// el banner de aviso de IA (mismo criterio que viewDetail). La usan tanto
// resized() (al cambiar el tamaño de la terminal) como el manejo de
// docLoadedMsg (al terminar de cargar un documento), para que ninguno de
// los dos reintroduzca el desborde ajustando detailBody.Height por su
// cuenta.
func (m Model) detailBodySize() (width, height int) {
	dw, dh := m.detailSize()
	if !m.loadingDoc && m.docErr == nil && m.detailSource == docs.SourceAIGenerated {
		dh = max(5, dh-aiWarningBlockHeight())
	}
	return dw, dh
}

func (m Model) viewDetail() string {
	header := detailHeader(m.detailTool, m.detailSource, m.detailTransl)

	var body string
	switch {
	case m.loadingDoc:
		body = "\n  " + m.spinner.View() + " Cargando documentación de " + m.detailTool.Name + "...\n"
	case m.docErr != nil:
		body = errorStyle.Render("Error: " + m.docErr.Error())
	default:
		body = m.detailBody.View()
	}

	sections := []string{header, ""}

	// Aviso prominente e inamovible (no el footer chico de detailWarning)
	// cuando el contenido mostrado fue generado por IA. Se saltea mientras
	// carga o si hubo error, para no arrastrar el estado de una herramienta
	// previamente vista.
	if !m.loadingDoc && m.docErr == nil && m.detailSource == docs.SourceAIGenerated {
		sections = append(sections, aiWarningStyle.Render(docs.AIGeneratedWarning), "")
	}

	sections = append(sections, body, "")

	footer := statusBarStyle.Render("↑/↓ pgup/pgdn scroll · f favorito · i instalar · esc/q volver · ? ayuda")
	if m.detailWarning != "" {
		footer = errorStyle.Render("Aviso: "+m.detailWarning) + "\n" + footer
	}
	if m.statusMsg != "" {
		footer = mutedStyle.Render(m.statusMsg) + "\n" + footer
	}
	sections = append(sections, footer)

	return lipgloss.JoinVertical(lipgloss.Left, sections...)
}

// detailHeader arma el header de la vista de detalle con Lipgloss,
// consistente en estilo con el de `blackarch-cli show` (cmd/show.go), del
// que no puede importarse directamente: internal/tui no puede depender de
// cmd/ (ver CLAUDE.md).
func detailHeader(tool store.Tool, source string, translated bool) string {
	translatedLabel := "No"
	if translated {
		translatedLabel = "Sí"
	}

	lines := []string{
		titleStyle.Render(textsafe.Sanitize(tool.Name)),
		fmt.Sprintf("%s %s", labelStyle.Render("Categoría:"), textsafe.Sanitize(tool.Category)),
		fmt.Sprintf("%s %s", labelStyle.Render("Versión:"), textsafe.Sanitize(tool.Version)),
		fmt.Sprintf("%s %s", labelStyle.Render("Fuente:"), source),
		fmt.Sprintf("%s %s", labelStyle.Render("Traducido:"), translatedLabel),
	}

	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}
