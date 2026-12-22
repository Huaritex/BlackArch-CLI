// Package cmd contiene los comandos Cobra de la CLI.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/huaritex/blackarch-cli/internal/render"
	"github.com/huaritex/blackarch-cli/internal/theme"
	"github.com/huaritex/blackarch-cli/internal/tui"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "blackarch-cli",
	Short: "Explora el catálogo de herramientas de BlackArch Linux",
	Long: "blackarch-cli es una CLI interactiva para explorar el catálogo de\n" +
		"herramientas de BlackArch Linux (~2800 tools), con búsqueda por\n" +
		"categoría, manuales traducidos vía IA e instalación directa vía pacman.\n\n" +
		"Ejecutada sin subcomando abre el explorador interactivo de 3 paneles\n" +
		"(equivalente a \"blackarch-cli browse\"). Para iniciar sin conexión en una\n" +
		"base vacía, corré \"blackarch-cli update --starter\". Usá \"blackarch-cli update\"\n" +
		"para descargar el catálogo completo o \"blackarch-cli quickstart\" para la guía.",
	Example: "  blackarch-cli update --starter\n" +
		"  blackarch-cli\n" +
		"  blackarch-cli quickstart",
	// Sin subcomando, blackarch-cli abre el mismo explorador interactivo
	// que `blackarch-cli browse`.
	RunE: runBrowse,
	// Los errores retornados por los RunE ya vienen con contexto propio; no
	// tiene sentido repetir el usage ni el prefijo "Error:" de Cobra, el
	// formato amigable lo aplica main a través de Execute.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		p, err := theme.Resolve(themeName)
		if err != nil {
			return err
		}
		applyTheme(p)
		tui.ApplyTheme(p)
		render.SetPlain(theme.IsPlain(themeName))
		return nil
	},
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return rootCmd.ExecuteContext(ctx)
}

var jsonOutput bool
var themeName string

func init() {
	rootCmd.PersistentFlags().StringVar(&themeName, "theme", os.Getenv("BLACKARCH_THEME"), "tema: red, classic o plain (BLACKARCH_THEME)")
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "salida JSON sin estilos (comandos de lectura)")
}
