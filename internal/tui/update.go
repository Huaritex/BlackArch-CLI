package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// Update despacha los mensajes del framework (tamaño de ventana, resultados
// asíncronos de carga) y, para eventos de teclado, delega según el modo
// activo.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.ready = true
		m = m.resized()
		return m, nil

	case categoriesLoadedMsg:
		if msg.err != nil {
			m.err = fmt.Errorf("cargar categorías: %w", msg.err)
			return m, nil
		}
		m.categories = msg.categories
		if cat, ok := m.selectedCategory(); ok {
			return m, loadToolsCmd(m.ctx, m.db, cat.Name, "")
		}
		return m, nil

	case favoritesLoadedMsg:
		if msg.err == nil {
			favs := make(map[string]bool, len(msg.names))
			for _, name := range msg.names {
				favs[name] = true
			}
			m.favorites = favs
		}
		return m, nil

	case toolsLoadedMsg:
		if msg.err != nil {
			m.err = fmt.Errorf("cargar herramientas: %w", msg.err)
			return m, nil
		}
		m.tools = msg.tools
		m.toolIdx = 0
		return m, nil

	case docLoadedMsg:
		m.loadingDoc = false
		if msg.err != nil {
			m.docErr = msg.err
			return m, nil
		}
		m.docErr = nil
		m.detailSource = msg.source
		m.detailTransl = msg.translated
		m.detailWarning = msg.warning

		// Recalcular la altura del viewport ahora que se conoce la fuente:
		// si el banner de aviso de IA va a mostrarse (ver viewDetail),
		// detailBodySize descuenta sus líneas para no exceder la altura de
		// la terminal.
		_, dh := m.detailBodySize()
		m.detailBody.Height = dh

		m.detailBody.SetContent(msg.body)
		m.detailBody.GotoTop()
		return m, nil

	case searchHistoryLoadedMsg:
		if msg.err == nil {
			m.searchHistory = msg.queries
		}
		return m, nil

	case installStartedMsg:
		m.installEvents = msg.events
		return m, waitForInstallEvent(msg.events)

	case installLineMsg:
		m.installOutput = append(m.installOutput, string(msg))
		m.installViewport.SetContent(strings.Join(m.installOutput, "\n"))
		m.installViewport.GotoBottom()
		return m, waitForInstallEvent(m.installEvents)

	case installDoneMsg:
		m.installRunning = false
		m.installDone = true
		m.installErr = msg.err
		return m, nil

	case askResultMsg:
		m.loadingAsk = false
		m.askErr = msg.err
		m.askResults = msg.results
		m.askFromAI = msg.fromAI
		m.askIdx = 0
		return m, nil

	case playbooksLoadedMsg:
		m.playbooksErr = msg.err
		if msg.err == nil {
			m.playbooks = msg.playbooks
		}
		return m, nil

	case playbookResolvedMsg:
		m.pbLoading = false
		m.pbErr = msg.err
		m.pbSteps = msg.steps
		m.pbIdx = 0
		return m, nil

	case spinner.TickMsg:
		if !m.loadingDoc && !m.installRunning && !m.loadingAsk {
			return m, nil
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}

		switch m.mode {
		case modeFilter:
			return m.handleFilterKey(msg)
		case modeDetail:
			return m.handleDetailKey(msg)
		case modeHelp:
			return m.handleHelpKey(msg)
		case modeConfirmInstall:
			return m.handleConfirmInstallKey(msg)
		case modeInstall:
			return m.handleInstallKey(msg)
		case modeAsk:
			return m.handleAskInputKey(msg)
		case modeAskResults:
			return m.handleAskResultsKey(msg)
		case modePlaybookList:
			return m.handlePlaybookListKey(msg)
		case modePlaybookDetail:
			return m.handlePlaybookDetailKey(msg)
		default:
			return m.handleBrowseKey(msg)
		}
	}

	return m, nil
}

// toggleFavorite marca/desmarca como favorita la herramienta relevante al
// modo actual (ver currentTool). Es una operación local a SQLite, rápida,
// por lo que se ejecuta sincrónicamente sin necesidad de un tea.Cmd async.
func (m Model) toggleFavorite() (tea.Model, tea.Cmd) {
	tool, ok := m.currentTool()
	if !ok {
		return m, nil
	}

	if m.favorites == nil {
		m.favorites = map[string]bool{}
	}

	if m.favorites[tool.Name] {
		if err := m.db.RemoveFavorite(m.ctx, tool.Name); err != nil {
			m.err = err
			return m, nil
		}
		delete(m.favorites, tool.Name)
		m.statusMsg = fmt.Sprintf("%s quitado de favoritos.", tool.Name)
		return m, nil
	}

	if err := m.db.AddFavorite(m.ctx, tool.Name); err != nil {
		m.err = err
		return m, nil
	}
	m.favorites[tool.Name] = true
	m.statusMsg = fmt.Sprintf("%s marcado como favorito.", tool.Name)
	return m, nil
}

// startInstallConfirm abre el diálogo de confirmación de instalación para
// la herramienta relevante al modo actual.
func (m Model) startInstallConfirm() (tea.Model, tea.Cmd) {
	tool, ok := m.currentTool()
	if !ok {
		return m, nil
	}
	m.prevMode = m.mode
	m.installTarget = tool.Name
	m.installTargets = nil
	m.mode = modeConfirmInstall
	m.installPassword.SetValue("")
	return m, m.installPassword.Focus()
}

// startBatchInstallConfirm abre el mismo diálogo de confirmación que
// startInstallConfirm pero para instalar varias herramientas de una (ver
// 'I' en modePlaybookDetail, internal/tui/playbook.go).
func (m Model) startBatchInstallConfirm(toolNames []string) (tea.Model, tea.Cmd) {
	if len(toolNames) == 0 {
		return m, nil
	}
	m.prevMode = m.mode
	m.installTarget = ""
	m.installTargets = toolNames
	m.mode = modeConfirmInstall
	m.installPassword.SetValue("")
	return m, m.installPassword.Focus()
}

// startPlaybooks abre el listado de playbooks (tecla 'p'). Los playbooks ya
// están cargados desde Init (loadPlaybooksCmd), así que no hace falta un
// tea.Cmd async acá.
func (m Model) startPlaybooks() (tea.Model, tea.Cmd) {
	m.prevMode = m.mode
	m.mode = modePlaybookList
	return m, nil
}

// installLabel describe el objetivo de la instalación en curso (un solo
// installTarget, o la cantidad de installTargets en una instalación en
// lote), usado por viewConfirmInstall y viewInstall.
func (m Model) installLabel() string {
	if len(m.installTargets) > 0 {
		return fmt.Sprintf("%d herramientas (%s)", len(m.installTargets), strings.Join(m.installTargets, ", "))
	}
	return m.installTarget
}

// openDetail abre la vista de detalle full-screen para la herramienta
// resaltada en el panel central. Ver openDetailFor.
func (m Model) openDetail() (tea.Model, tea.Cmd) {
	tool, ok := m.selectedTool()
	if !ok {
		return m, nil
	}
	return m.openDetailFor(tool)
}

// openDetailFor abre la vista de detalle full-screen para tool directamente,
// sin pasar por la selección del panel central, disparando la resolución+
// traducción+renderizado de su documentación de forma asíncrona (con
// spinner mientras carga, para no bloquear la UI). La usan tanto openDetail
// (herramienta resaltada en browse) como los resultados del asistente (ver
// handleAskResultsKey en ask.go), donde la herramienta relevante no
// necesariamente está en m.tools.
func (m Model) openDetailFor(tool store.Tool) (tea.Model, tea.Cmd) {
	m.prevMode = m.mode
	m.mode = modeDetail
	m.detailTool = tool
	m.docErr = nil
	m.detailWarning = ""
	m.loadingDoc = true

	dw, dh := m.detailSize()
	m.detailBody = viewport.New(dw, dh)

	return m, tea.Batch(loadDocCmd(m.ctx, m.db, tool, targetLang, max(20, dw-2)), m.spinner.Tick)
}

// startAsk abre el prompt de consulta en lenguaje natural del asistente
// (tecla 'a'), reseteando cualquier resultado previo.
func (m Model) startAsk() (tea.Model, tea.Cmd) {
	m.prevMode = m.mode
	m.mode = modeAsk
	m.askInput.SetValue("")
	m.askErr = nil
	m.askResults = nil
	return m, m.askInput.Focus()
}
