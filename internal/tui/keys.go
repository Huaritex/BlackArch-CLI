package tui

import "github.com/charmbracelet/bubbles/key"

// keyMap agrupa los atajos de teclado usados en las vistas de navegación
// (browse) y de detalle. La vista de filtro y los overlays de ayuda/
// confirmación manejan sus propias teclas puntuales por separado, ya que
// capturan casi todo el input como texto o como sí/no.
type keyMap struct {
	Up         key.Binding
	Down       key.Binding
	Left       key.Binding
	Right      key.Binding
	Tab        key.Binding
	Filter     key.Binding
	Enter      key.Binding
	Favorite   key.Binding
	Install    key.Binding
	InstallAll key.Binding
	Ask        key.Binding
	Playbooks  key.Binding
	Help       key.Binding
	Back       key.Binding
}

var keys = keyMap{
	Up:         key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/k", "subir")),
	Down:       key.NewBinding(key.WithKeys("down", "j"), key.WithHelp("↓/j", "bajar")),
	Left:       key.NewBinding(key.WithKeys("left", "h"), key.WithHelp("←/h", "panel categorías")),
	Right:      key.NewBinding(key.WithKeys("right", "l"), key.WithHelp("→/l", "panel herramientas")),
	Tab:        key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "cambiar de panel")),
	Filter:     key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filtrar en vivo")),
	Enter:      key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "abrir detalle")),
	Favorite:   key.NewBinding(key.WithKeys("f"), key.WithHelp("f", "favorito")),
	Install:    key.NewBinding(key.WithKeys("i"), key.WithHelp("i", "instalar")),
	InstallAll: key.NewBinding(key.WithKeys("I"), key.WithHelp("I", "instalar playbook completo")),
	Ask:        key.NewBinding(key.WithKeys("a"), key.WithHelp("a", "preguntar")),
	Playbooks:  key.NewBinding(key.WithKeys("p"), key.WithHelp("p", "playbooks")),
	Help:       key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "ayuda")),
	// Back se usa tanto para "volver" en vistas anidadas como para "salir"
	// en la vista raíz; el significado exacto lo decide cada handler.
	Back: key.NewBinding(key.WithKeys("esc", "q"), key.WithHelp("esc/q", "volver/salir")),
}

// helpEntries lista, en orden de presentación, los atajos mostrados en el
// panel de ayuda ('?').
func helpEntries() [][2]string {
	return [][2]string{
		{"↑/k  ↓/j", "mover selección dentro del panel activo"},
		{"←/h  →/l  tab", "cambiar entre el panel de categorías y el de herramientas"},
		{"/", "filtrar herramientas en vivo (↑/↓ siguen moviendo la selección)"},
		{"enter", "abrir el detalle de la herramienta seleccionada"},
		{"f", "marcar/desmarcar la herramienta como favorita"},
		{"i", "instalar la herramienta seleccionada (pide confirmación y contraseña de sudo)"},
		{"a", "preguntar en lenguaje natural qué herramienta usar (rankeo por IA si hay proveedor configurado)"},
		{"p", "ver playbooks: colecciones curadas de herramientas por tarea"},
		{"?", "mostrar/ocultar esta ayuda"},
		{"esc/q", "volver a la vista anterior, o salir desde la vista raíz"},
	}
}
