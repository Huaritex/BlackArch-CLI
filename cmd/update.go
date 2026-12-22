package cmd

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/capabilities"
	"github.com/huaritex/blackarch-cli/internal/catalog"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Sincroniza el catálogo local con la fuente remota de BlackArch",
	Long: "Descarga el catálogo de herramientas de BlackArch y lo guarda en una\n" +
		"base SQLite local, que es la que usan el resto de los comandos. Es el\n" +
		"primer comando a correr tras instalar la CLI, y conviene repetirlo\n" +
		"cada tanto para mantener el catálogo al día. La sincronización\n" +
		"requiere conexión; las consultas posteriores funcionan offline.",
	Example: "  blackarch-cli update",
	Args:    cobra.NoArgs,
	RunE:    runUpdate,
}

func init() {
	updateCmd.Flags().Bool("starter", false, "carga el catálogo inicial sin red en una base vacía")
	rootCmd.AddCommand(updateCmd)
}

func runUpdate(cmd *cobra.Command, args []string) (err error) {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	db, err := openOrCreateDB(ctx)
	if err != nil {
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer closeDB(db, &err)

	starter, _ := cmd.Flags().GetBool("starter")
	if starter {
		tools := catalog.Starter()
		if err := db.SeedCatalog(ctx, tools); err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(cmd, map[string]any{"source": "starter", "tool_count": len(tools)})
		}
		_, err := fmt.Fprintf(out, "Catálogo inicial offline cargado con %d herramientas. Usá update para sincronizar el catálogo completo.\n", len(tools))
		return err
	}

	cards, err := capabilities.Load()
	if err != nil {
		return fmt.Errorf("cargar fichas de capacidades: %w", err)
	}

	stopSpinner := func() {}
	if !jsonOutput {
		stopSpinner = startSpinner(out, "Sincronizando catálogo de BlackArch...")
	}
	result, syncErr := catalog.Sync(ctx, db)
	stopSpinner()

	if syncErr != nil {
		return fmt.Errorf("sincronizar catálogo: %w", syncErr)
	}

	if result.Skipped > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: %d líneas de la fuente se descartaron por mal formadas.\n", result.Skipped)
	}
	tools, err := db.ListTools(ctx)
	if err != nil {
		return fmt.Errorf("consultar versiones de fichas después de sincronizar: %w", err)
	}
	stale := capabilities.StaleCards(tools, cards)
	if jsonOutput {
		return writeJSON(cmd, struct {
			catalog.SyncResult
			StaleCards []capabilities.Revision `json:"stale_cards"`
		}{result, stale})
	}
	if len(stale) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: %d fichas requieren revisión. Consultá blackarch-cli capabilities --stale.\n", len(stale))
	}

	fmt.Fprintf(out, "%d herramientas sincronizadas en %d categorías.\n", result.ToolCount, result.CategoryCount)
	if result.Uncategorized > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: %d herramientas vienen sin categoría en la fuente.\n", result.Uncategorized)
	}
	return nil
}

// startSpinner imprime un spinner de texto simple (\r + frames) en w hasta
// que se llame a la función retornada, que detiene el spinner y limpia la
// línea. Fuera de una terminal no escribe nada.
func startSpinner(w io.Writer, label string) func() {
	if !stdoutIsTerminal(w) {
		return func() {}
	}
	frames := []rune{'⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'}
	done := make(chan struct{})
	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()

		i := 0
		for {
			select {
			case <-done:
				fmt.Fprintf(w, "\r%s\r", strings.Repeat(" ", len(label)+2))
				return
			case <-ticker.C:
				fmt.Fprintf(w, "\r%c %s", frames[i%len(frames)], label)
				i++
			}
		}
	}()

	return func() {
		close(done)
		<-stopped
	}
}
