package cmd

import (
	"context"
	"errors"
	"fmt"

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
		"Requiere haber sincronizado el catálogo antes con \"blackarch-cli update\".",
	Example: "  blackarch-cli browse",
	Args:    cobra.NoArgs,
	RunE:    runBrowse,
}

func init() {
	rootCmd.AddCommand(browseCmd)
}

// runBrowse abre la interfaz interactiva de 3 paneles (internal/tui). Es el
// RunE tanto de `blackarch-cli browse` como del comando raíz sin argumentos.
func runBrowse(cmd *cobra.Command, args []string) error {
	ctx := context.Background()

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			fmt.Fprintln(cmd.OutOrStdout(), errCatalogNotSynced)
			return nil
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	program := tea.NewProgram(tui.New(db), tea.WithAltScreen())
	if _, err := program.Run(); err != nil {
		return fmt.Errorf("ejecutar interfaz interactiva: %w", err)
	}

	return nil
}
