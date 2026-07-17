package catalog

// Tool representa una herramienta del catálogo de BlackArch Linux tal como
// se publica en la fuente remota.
type Tool struct {
	Name        string
	Version     string
	Description string
	Category    string
	Homepage    string
}
