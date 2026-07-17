// Package cmd contiene los comandos Cobra de la CLI.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "blackarch-cli",
	Short: "Explora el catálogo de herramientas de BlackArch Linux",
	Long: "blackarch-cli es una CLI interactiva para explorar el catálogo de\n" +
		"herramientas de BlackArch Linux (~2800 tools), con búsqueda por\n" +
		"categoría, manuales traducidos vía IA e instalación directa vía pacman.\n\n" +
		"Ejecutada sin subcomando abre el explorador interactivo de 3 paneles\n" +
		"(equivalente a \"blackarch-cli browse\"). Antes del primer uso hay que\n" +
		"sincronizar el catálogo local con \"blackarch-cli update\".",
	Example: "  blackarch-cli update\n" +
		"  blackarch-cli\n" +
		"  blackarch-cli search wifi",
	// Sin subcomando, blackarch-cli abre el mismo explorador interactivo
	// que `blackarch-cli browse`.
	RunE: runBrowse,
	// Los errores retornados por los RunE ya vienen con contexto propio; no
	// tiene sentido repetir el usage ni el prefijo "Error:" de Cobra, el
	// formato amigable lo aplica main a través de Execute.
	SilenceUsage:  true,
	SilenceErrors: true,
}

// SetVersion configura la versión mostrada por `blackarch-cli --version`.
// La llama main con los valores inyectados por GoReleaser en los builds de
// release (o los defaults "dev"/"none" en builds locales).
func SetVersion(version, commit string) {
	rootCmd.Version = fmt.Sprintf("%s (commit %s)", version, commit)
}

// Execute corre el comando raíz de la CLI.
func Execute() error {
	return rootCmd.Execute()
}
