package cmd

import (
	"context"
	"errors"
	"fmt"
	"github.com/huaritex/blackarch-cli/internal/assist"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/tui"
)

var browseCmd = &cobra.Command{
	Use:   "browse",
	Short: "Abre el explorador interactivo del catálogo (categorías, búsqueda, manuales)",
	Long: "Abre la interfaz interactiva de 3 paneles: categorías a la izquierda,\n" +
		"herramientas al centro y preview a la derecha. Desde ahí se puede\n" +
		"filtrar en vivo (/), abrir el manual traducido (enter), marcar\n" +
		"favoritos (f) e instalar vía pacman (i). Presioná ? dentro de la\n" +
		"interfaz para ver todos los atajos de teclado.\n\n" +
		"En una base vacía, corré \"blackarch-cli update --starter\" para empezar sin red.\n" +
		"Usá \"blackarch-cli update\" para descargar el catálogo completo.",
	Example: "  blackarch-cli browse",
	Args:    cobra.NoArgs,
	RunE:    runBrowse,
}

func init() {
	addLocalAssistFlags(browseCmd)
	rootCmd.AddCommand(browseCmd)
}

// runBrowse abre la interfaz interactiva de 3 paneles (internal/tui). Es el
// RunE tanto de `blackarch-cli browse` como del comando raíz sin argumentos.
func runBrowse(cmd *cobra.Command, args []string) error {
	if jsonOutput {
		return fmt.Errorf("browse es interactivo y no admite --json")
	}
	ctx := cmd.Context()

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			return errCatalogNotSynced
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	model := tui.New(db)
	if options := localAssistByCommand[cmd]; options != nil && (options.offline || options.hybrid || options.personalize) {
		if !validSimilarity(options.minSimilarity) {
			return fmt.Errorf("--min-similarity debe estar entre -1 y 1")
		}
		model = model.WithLocalAssist(ctx, func(ctx context.Context, query string) ([]assist.Recommendation, string, error) {
			recs, mode, warning, err := options.recommend(ctx, db, query)
			if warning != "" {
				return recs, warning, err
			}
			return recs, fmt.Sprintf("Recuperación local (%s).", mode), err
		})
	}
	program := tea.NewProgram(model, tea.WithAltScreen(), tea.WithContext(ctx))
	if _, err := program.Run(); err != nil {
		return fmt.Errorf("ejecutar interfaz interactiva: %w", err)
	}

	return nil
}
