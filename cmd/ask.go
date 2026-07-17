package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/assist"
)

// askReasonMaxLen trunca el motivo mostrado por herramienta en la tabla de
// resultados; más largo que descriptionMaxLen porque acá es una oración
// completa (la razón que da el modelo), no una descripción de catálogo.
const askReasonMaxLen = 90

var askCmd = &cobra.Command{
	Use:   "ask <descripción de la tarea>",
	Short: "Preguntá en lenguaje natural qué herramienta del catálogo conviene usar",
	Long: "Describí en lenguaje natural qué querés hacer y la CLI sugiere\n" +
		"herramientas del catálogo local relevantes. Primero acota candidatas\n" +
		"reales por búsqueda de texto completo (FTS5) y recién sobre esa\n" +
		"lista le pide a un modelo (vía OpenRouter) que elija y justifique:\n" +
		"el modelo nunca puede sugerir una herramienta que no esté en el\n" +
		"catálogo local. Sin OPENROUTER_API_KEY configurada (o si la llamada\n" +
		"falla), igual muestra los mejores candidatos por búsqueda, sin\n" +
		"ranking ni motivo de IA.\n\n" +
		"No hace falta entrecomillar la consulta.",
	Example: "  blackarch-cli ask necesito capturar un handshake wpa2\n" +
		"  blackarch-cli ask quiero hacer sql injection en una app web",
	Args: cobra.MinimumNArgs(1),
	RunE: runAsk,
}

func init() {
	rootCmd.AddCommand(askCmd)
}

func runAsk(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()
	query := strings.Join(args, " ")

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			fmt.Fprintln(out, errCatalogNotSynced)
			return nil
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	recs, fromAI, err := assist.Recommend(ctx, db, query)
	if err != nil {
		return fmt.Errorf("resolver recomendaciones: %w", err)
	}

	if len(recs) == 0 {
		fmt.Fprintln(out, "No encontré herramientas del catálogo local relacionadas con esa consulta.")
		fmt.Fprintln(out, "Probá con otras palabras, o \"blackarch-cli search <término>\" para una búsqueda más amplia.")
		return nil
	}

	if fromAI {
		fmt.Fprintln(out, aiWarningStyle.Render(assist.Warning))
	} else {
		fmt.Fprintln(out, "Coincidencias por búsqueda de texto (sin ranking por IA); configurá OPENROUTER_API_KEY para sugerencias justificadas.")
	}
	fmt.Fprintln(out)

	rows := make([][]string, 0, len(recs))
	for _, r := range recs {
		reason := r.Reason
		if reason == "" {
			reason = "—"
		}
		rows = append(rows, []string{r.Tool.Name, r.Tool.Category, truncate(reason, askReasonMaxLen)})
	}

	fmt.Fprintln(out, newTable([]string{"NOMBRE", "CATEGORÍA", "MOTIVO"}, rows))
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Ver más: \"blackarch-cli show <tool>\" · Instalar: \"blackarch-cli install <tool>\"")
	return nil
}
