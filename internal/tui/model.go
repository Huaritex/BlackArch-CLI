package tui

import (
	"context"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

// targetLang es el idioma al que se traducen los manuales mostrados en la
// vista de detalle, si el idioma detectado del contenido es distinto.
const targetLang = "es"

// panelChrome son las columnas que cada panel consume además de su Width():
// 2 de borde (izquierdo+derecho) más 2 de padding horizontal.
const panelChrome = 4

// searchHistoryLimit acota cuántas queries recientes se cargan para las
// sugerencias de autocompletado del filtro.
const searchHistoryLimit = 20

// mode identifica qué vista está activa dentro del programa.
type mode int

const (
	modeBrowse mode = iota
	modeFilter
	modeDetail
	modeHelp
	modeConfirmInstall
	modeInstall
)

// focusZone identifica qué panel tiene el foco del teclado en modeBrowse/
// modeFilter.
type focusZone int

const (
	focusCategories focusZone = iota
	focusToolList
)

// Model es el modelo raíz de la TUI de blackarch-cli: coordina los tres
// paneles de exploración (categorías, herramientas, preview), la vista de
// detalle full-screen y los overlays de ayuda/confirmación.
type Model struct {
	ctx context.Context
	db  *store.DB

	width, height int
	ready         bool

	mode     mode
	prevMode mode
	focus    focusZone

	categories  []store.Category
	categoryIdx int

	tools   []store.Tool
	toolIdx int

	favorites map[string]bool

	searchInput textinput.Model
	query       string

	spinner    spinner.Model
	loadingDoc bool

	detailTool    store.Tool
	detailBody    viewport.Model
	detailSource  string
	detailTransl  bool
	detailWarning string
	docErr        error

	installTarget   string
	installPassword textinput.Model

	installRunning  bool
	installDone     bool
	installOutput   []string
	installViewport viewport.Model
	installErr      error
	installEvents   chan install.Event

	searchHistory []string

	statusMsg string
	err       error
}

// New crea el modelo raíz de la TUI, listo para pasarse a tea.NewProgram.
// db debe estar ya abierta; New la usa además para configurar el traductor
// (internal/translate) usado por la vista de detalle.
func New(db *store.DB) Model {
	translate.Configure(db)

	ti := textinput.New()
	ti.Prompt = "/ "
	ti.Placeholder = "escribí para filtrar..."
	ti.CharLimit = 200

	pi := textinput.New()
	pi.Prompt = "Contraseña sudo: "
	pi.EchoMode = textinput.EchoPassword
	pi.EchoCharacter = '•'
	pi.CharLimit = 200

	return Model{
		ctx:             context.Background(),
		db:              db,
		favorites:       map[string]bool{},
		searchInput:     ti,
		installPassword: pi,
		spinner:         spinner.New(spinner.WithSpinner(spinner.Dot)),
		detailBody:      viewport.New(0, 0),
		installViewport: viewport.New(0, 0),
	}
}

// Init dispara la carga inicial de categorías, favoritos e historial de
// búsqueda.
func (m Model) Init() tea.Cmd {
	return tea.Batch(
		loadCategoriesCmd(m.ctx, m.db),
		loadFavoritesCmd(m.ctx, m.db),
		loadSearchHistoryCmd(m.ctx, m.db),
	)
}

// View despacha el render según el modo activo.
func (m Model) View() string {
	if !m.ready {
		return "Cargando blackarch-cli...\n"
	}

	switch m.mode {
	case modeHelp:
		return m.viewHelp()
	case modeConfirmInstall:
		return m.viewConfirmInstall()
	case modeInstall:
		return m.viewInstall()
	case modeDetail:
		return m.viewDetail()
	default:
		return m.viewBrowse()
	}
}

func (m Model) resized() Model {
	m.searchInput.Width = max(10, m.centralWidth()-4)
	dw, dh := m.detailBodySize()
	m.detailBody.Width = dw
	m.detailBody.Height = dh
	iw, ih := m.detailSize()
	m.installViewport.Width = iw
	m.installViewport.Height = ih
	return m
}

func (m Model) selectedCategory() (store.Category, bool) {
	if m.categoryIdx < 0 || m.categoryIdx >= len(m.categories) {
		return store.Category{}, false
	}
	return m.categories[m.categoryIdx], true
}

func (m Model) selectedTool() (store.Tool, bool) {
	if m.toolIdx < 0 || m.toolIdx >= len(m.tools) {
		return store.Tool{}, false
	}
	return m.tools[m.toolIdx], true
}

// currentTool devuelve la herramienta relevante para acciones globales
// (favorito, instalar): la del detalle si estamos en esa vista, o si no la
// resaltada en el panel central.
func (m Model) currentTool() (store.Tool, bool) {
	if m.mode == modeDetail {
		return m.detailTool, true
	}
	return m.selectedTool()
}

func (m Model) categoriesWidth() int {
	return max(16, (m.width-3*panelChrome)*22/100)
}

func (m Model) previewWidth() int {
	return max(22, (m.width-3*panelChrome)*30/100)
}

func (m Model) centralWidth() int {
	used := m.categoriesWidth() + m.previewWidth()
	return max(20, m.width-3*panelChrome-used)
}

func (m Model) panelHeight() int {
	return max(5, m.height-1-2) // 1 barra de estado + 2 de borde
}

func (m Model) detailSize() (width, height int) {
	return max(20, m.width-2), max(5, m.height-9)
}
