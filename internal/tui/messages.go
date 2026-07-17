package tui

import (
	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/playbook"
	"github.com/huaritex/blackarch-cli/internal/store"
)

// categoriesLoadedMsg llega cuando termina de cargarse el listado de
// categorías desde store.
type categoriesLoadedMsg struct {
	categories []store.Category
	err        error
}

// favoritesLoadedMsg llega cuando termina de cargarse el conjunto de
// herramientas marcadas como favoritas.
type favoritesLoadedMsg struct {
	names []string
	err   error
}

// toolsLoadedMsg llega cuando termina una consulta al catálogo (listado por
// categoría o búsqueda FTS5) para poblar el panel central.
type toolsLoadedMsg struct {
	tools []store.Tool
	err   error
}

// docLoadedMsg llega cuando termina de resolverse y renderizarse la
// documentación de una herramienta para la vista de detalle. warning se
// setea (sin ser un error fatal) cuando la traducción falló pero se pudo
// mostrar el contenido original igual.
type docLoadedMsg struct {
	body       string
	source     string
	translated bool
	warning    string
	err        error
}

// searchHistoryLoadedMsg llega cuando termina de cargarse el historial de
// búsquedas recientes, usado para las sugerencias de autocompletado del
// filtro del panel central.
type searchHistoryLoadedMsg struct {
	queries []string
	err     error
}

// installStartedMsg llega apenas arranca el subproceso de instalación; trae
// el canal por el que se reciben las líneas de progreso (ver
// waitForInstallEvent en commands.go).
type installStartedMsg struct {
	events chan install.Event
}

// installLineMsg es una línea de output (stdout/stderr combinados) del
// subproceso de instalación.
type installLineMsg string

// installDoneMsg llega cuando el subproceso de instalación termina, con o
// sin error.
type installDoneMsg struct {
	err error
}

// askResultMsg llega cuando termina de resolverse una consulta en lenguaje
// natural (ver assist.Recommend), con las recomendaciones y si vinieron
// rankeadas por IA o degradadas a candidatos por búsqueda FTS5.
type askResultMsg struct {
	results []assist.Recommendation
	fromAI  bool
	err     error
}

// playbooksLoadedMsg llega cuando termina de cargarse (parsearse) el listado
// de playbooks embebidos.
type playbooksLoadedMsg struct {
	playbooks []playbook.Playbook
	err       error
}

// playbookResolvedMsg llega cuando terminan de resolverse los pasos de un
// playbook contra el catálogo local (ver playbook.Playbook.Resolve).
type playbookResolvedMsg struct {
	steps []playbook.ResolvedStep
	err   error
}
