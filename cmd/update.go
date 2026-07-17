package cmd

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/catalog"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Sincroniza el catálogo local con la fuente remota de BlackArch",
	Long: "Descarga el catálogo de herramientas de BlackArch y lo guarda en una\n" +
		"base SQLite local, que es la que usan el resto de los comandos. Es el\n" +
		"primer comando a correr tras instalar la CLI, y conviene repetirlo\n" +
		"cada tanto para mantener el catálogo al día. Si no hay conexión, se\n" +
		"usa el snapshot offline embebido en el binario.",
	Example: "  blackarch-cli update",
	Args:    cobra.NoArgs,
	RunE:    runUpdate,
}

func init() {
	rootCmd.AddCommand(updateCmd)
}

func runUpdate(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()

	db, err := openOrCreateDB(ctx)
	if err != nil {
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	stopSpinner := startSpinner(out, "Sincronizando catálogo de BlackArch...")
	result, syncErr := catalog.Sync(ctx, db)
	stopSpinner()

	if syncErr != nil {
		return fmt.Errorf("sincronizar catálogo: %w", syncErr)
	}

	fmt.Fprintf(out, "%d herramientas sincronizadas en %d categorías.\n", result.ToolCount, result.CategoryCount)
	return nil
}

// startSpinner imprime un spinner de texto simple (\r + frames) en w hasta
// que se llame a la función retornada, que detiene el spinner y limpia la
// línea.
func startSpinner(w io.Writer, label string) func() {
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
