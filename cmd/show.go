package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/huaritex/blackarch-cli/internal/docs"
	"github.com/huaritex/blackarch-cli/internal/render"
	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

// fallbackRenderWidth se usa cuando stdout no es una TTY (ej. al pipear la
// salida a otro comando) y term.GetSize no puede determinar el ancho.
const fallbackRenderWidth = 100

var (
	showLang        string
	showNoTranslate bool
	showRaw         bool
)

// aiWarningStyle resalta docs.AIGeneratedWarning como un aviso imposible de
// pasar por alto (a diferencia de un footer chico): fondo de advertencia,
// texto en negrita.
var aiWarningStyle = lipgloss.NewStyle().
	Bold(true).
	Foreground(lipgloss.Color("#1A1A1A")).
	Background(lipgloss.Color("#F2C94C")).
	Padding(0, 1)

var showCmd = &cobra.Command{
	Use:   "show <tool>",
	Short: "Muestra los metadatos y el manual de una herramienta del catálogo",
	Long: "Muestra la ficha de una herramienta (categoría, versión, fuente) y su\n" +
		"manual renderizado en la terminal. Si el manual está en otro idioma,\n" +
		"se traduce automáticamente vía OpenRouter (requiere la variable de\n" +
		"entorno OPENROUTER_API_KEY); las traducciones se cachean para no\n" +
		"retraducir el mismo contenido. Con --no-translate se muestra el\n" +
		"original, y con --raw se imprime texto plano apto para pipes.",
	Example: "  blackarch-cli show sqlmap\n" +
		"  blackarch-cli show sqlmap --no-translate\n" +
		"  blackarch-cli show sqlmap --raw | less",
	Args: cobra.ExactArgs(1),
	RunE: runShow,
}

func init() {
	showCmd.Flags().StringVar(&showLang, "lang", "es", "idioma destino del manual (código ISO 639-1)")
	showCmd.Flags().BoolVar(&showNoTranslate, "no-translate", false, "muestra el manual original sin traducir")
	showCmd.Flags().BoolVar(&showRaw, "raw", false, "muestra texto plano sin renderizar Markdown (útil para pipes)")
	rootCmd.AddCommand(showCmd)
}

func runShow(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()
	name := args[0]

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			fmt.Fprintln(out, errCatalogNotSynced)
			return nil
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	tool, err := db.GetTool(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrToolNotFound) {
			fmt.Fprintf(out, "No se encontró la herramienta %q en el catálogo local.\n", name)
			return nil
		}
		return fmt.Errorf("obtener herramienta: %w", err)
	}

	doc, err := docs.Resolve(ctx, db, tool)
	if err != nil {
		return fmt.Errorf("resolver documentación de %q: %w", name, err)
	}

	// El aviso de documentación generada por IA se muestra siempre que
	// aplique, sin importar --raw, --no-translate ni --lang: ningún flag
	// puede desactivarlo.
	if doc.Source == docs.SourceAIGenerated {
		fmt.Fprintln(out, aiWarningStyle.Render(docs.AIGeneratedWarning))
		fmt.Fprintln(out)
	}

	content := doc.Content
	translated := false

	if !showNoTranslate && doc.Source != docs.SourceAIGenerated && doc.Language != showLang {
		translate.Configure(db)
		translatedText, err := translate.Translate(ctx, doc.Content, showLang)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: no se pudo traducir el manual (%v); mostrando el original.\n", err)
		} else {
			content = translatedText
			translated = true
		}
	}

	fmt.Fprintln(out, showHeader(tool, doc.Source, translated))

	if showRaw {
		fmt.Fprintln(out, content)
		return nil
	}

	rendered, err := render.Markdown(content, terminalWidth(out))
	if err != nil {
		return fmt.Errorf("renderizar manual: %w", err)
	}
	fmt.Fprint(out, rendered)

	return nil
}

// terminalWidth intenta determinar el ancho de la terminal a partir de out.
// Si out no es una TTY (por ejemplo al pipear a otro comando), usa un ancho
// fijo razonable.
func terminalWidth(out io.Writer) int {
	if f, ok := out.(*os.File); ok {
		if width, _, err := term.GetSize(int(f.Fd())); err == nil && width > 0 {
			return width
		}
	}
	return fallbackRenderWidth
}

func showHeader(tool store.Tool, source string, translated bool) string {
	labelStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7D56F4")).Width(12)
	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#04B575"))

	translatedLabel := "No"
	if translated {
		translatedLabel = "Sí"
	}

	lines := []string{
		titleStyle.Render(tool.Name),
		fmt.Sprintf("%s %s", labelStyle.Render("Categoría:"), tool.Category),
		fmt.Sprintf("%s %s", labelStyle.Render("Versión:"), tool.Version),
		fmt.Sprintf("%s %s", labelStyle.Render("Fuente:"), source),
		fmt.Sprintf("%s %s", labelStyle.Render("Traducido:"), translatedLabel),
	}

	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}
