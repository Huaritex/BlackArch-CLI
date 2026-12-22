package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/translate"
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
		"lista le pide a un modelo que elija y justifique:\n" +
		"el modelo nunca puede sugerir una herramienta que no esté en el\n" +
		"catálogo local. Sin un proveedor configurado (o si la llamada\n" +
		"falla), igual muestra los mejores candidatos por búsqueda, sin\n" +
		"ranking ni motivo de IA.\n\n" +
		"No hace falta entrecomillar la consulta.",
	Example: "  blackarch-cli ask documentación de nmap\n" +
		"  blackarch-cli ask documentación de Wireshark --provider claude",
	Args: cobra.MinimumNArgs(1),
	RunE: runAsk,
}

func init() {
	addProviderFlag(askCmd)
	addLocalAssistFlags(askCmd)
	rootCmd.AddCommand(askCmd)
}

func runAsk(cmd *cobra.Command, args []string) error {
	options := localAssistByCommand[cmd]
	local := options != nil && (options.offline || options.hybrid || options.personalize)
	var provider string
	if local {
		if cmd.Flags().Changed("provider") {
			return fmt.Errorf("--provider es incompatible con el modo local")
		}
		if !validSimilarity(options.minSimilarity) {
			return fmt.Errorf("--min-similarity debe estar entre -1 y 1")
		}
	} else {
		var err error
		provider, err = selectedProvider(cmd)
		if err != nil {
			return err
		}
	}
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	query := strings.Join(args, " ")

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			return errCatalogNotSynced
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	var recs []assist.Recommendation
	var fromAI bool
	var aiFailure error
	mode, warning := "", ""
	if local {
		recs, mode, warning, err = options.recommend(ctx, db, query)
	} else {
		translator := translate.New(db)
		translator.Provider = provider
		recommender := assist.Recommender{DB: db, Chat: translator.Chat, OnFallback: func(cause error) { aiFailure = cause }}
		recs, fromAI, err = recommender.Recommend(ctx, query)
	}
	if err != nil {
		return fmt.Errorf("resolver recomendaciones: %w", err)
	}

	if jsonOutput {
		if fromAI {
			warning = assist.Warning
		}
		if aiFailure != nil {
			warning = aiFailureWarning(aiFailure)
		}
		if recs == nil {
			recs = []assist.Recommendation{}
		}
		result := map[string]any{"recommendations": recs, "from_ai": fromAI, "warning": warning, "ai_failed": aiFailure != nil}
		if local {
			result["mode"] = mode
		}
		return writeJSON(cmd, result)
	}

	if aiFailure != nil {
		warning = aiFailureWarning(aiFailure)
	}
	if warning != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), warning)
	}
	if len(recs) == 0 {
		if fromAI {
			fmt.Fprintln(out, "El modelo no encontró una recomendación apropiada entre las herramientas candidatas.")
			return nil
		}
		fmt.Fprintln(out, "No encontré herramientas del catálogo local relacionadas con esa consulta.")
		fmt.Fprintln(out, "Probá con otras palabras, o \"blackarch-cli search <término>\" para una búsqueda más amplia.")
		return nil
	}

	if fromAI {
		fmt.Fprintln(out, aiWarningStyle.Render(assist.Warning))
	} else if local {
		fmt.Fprintf(out, "Recuperación local (%s).\n", mode)
	} else if aiFailure != nil {
		fmt.Fprintln(out, "Coincidencias por búsqueda de texto: el proveedor de IA falló, sin ranking ni motivo.")
	} else {
		fmt.Fprintln(out, "Coincidencias por búsqueda de texto (sin ranking por IA); configurá OPENROUTER_API_KEY y OPENROUTER_MODEL, o BLACKARCH_AI_PROVIDER, para sugerencias justificadas.")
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

// aiFailureWarning describe con precisión por qué no hubo ranking de IA. El
// error del proveedor ya excluye stderr y credenciales; se sanea igualmente.
func aiFailureWarning(cause error) string {
	return "Aviso: el proveedor de IA falló (" + textsafe.Sanitize(cause.Error()) + "); se muestran coincidencias por texto sin ranking."
}
