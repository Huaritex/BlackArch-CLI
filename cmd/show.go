package cmd

import (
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
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/theme"
	"github.com/huaritex/blackarch-cli/internal/translate"
)

// originCatalog marca las herramientas resueltas desde el catálogo BlackArch.
const originCatalog = "catálogo BlackArch"

// originLocalCatalog: entradas de Arch que la CLI añade a su catálogo.
const originLocalCatalog = "catálogo local"

// fallbackRenderWidth se usa cuando stdout no es una TTY (ej. al pipear la
// salida a otro comando) y term.GetSize no puede determinar el ancho.
const fallbackRenderWidth = 100

var (
	showLang        string
	showNoTranslate bool
	showRaw         bool
	showAllowExec   bool
	showOffline     bool
	showMetaOnly    bool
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
		"entorno OPENROUTER_API_KEY y OPENROUTER_MODEL, u otro proveedor en\n" +
		"BLACKARCH_AI_PROVIDER); las traducciones se cachean para no\n" +
		"retraducir el mismo contenido. Con --no-translate se muestra el\n" +
		"original, y con --raw se imprime texto plano apto para pipes.\n\n" +
		"Por defecto la consulta es pasiva: se lee la man page pero jamás se\n" +
		"ejecuta la herramienta. --allow-exec habilita `<tool> --help` como\n" +
		"fuente. Si la herramienta no está en el catálogo BlackArch (ej. nmap,\n" +
		"que viene de los repos de Arch), se resuelve en solo lectura contra\n" +
		"pacman/PATH/man indicando el origen.",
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
	showCmd.Flags().BoolVar(&showAllowExec, "allow-exec", false, "permite ejecutar `<tool> --help` para obtener documentación (ejecuta el binario local)")
	showCmd.Flags().BoolVar(&showOffline, "offline", false, "sin red: no consulta README remoto, IA ni traducción")
	showCmd.Flags().BoolVar(&showMetaOnly, "metadata-only", false, "muestra solo metadatos locales (sin man, help, README ni IA)")
	rootCmd.AddCommand(showCmd)
}

func runShow(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	name := args[0]
	// Sin terminal, con NO_COLOR o con --theme plain no sale ningún escape.
	plain := theme.IsPlain(themeName) || !stdoutIsTerminal(out)

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			return errCatalogNotSynced
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	opts := docs.Options{AllowExec: showAllowExec, Offline: showOffline, MetadataOnly: showMetaOnly}
	origin := originCatalog

	tool, err := db.GetTool(ctx, name)
	var doc docs.DocResult
	var warnings []string
	repository := ""
	switch {
	case err == nil:
		repository = tool.Origin
		if repository == "" {
			repository = store.OriginBlackArch
		}
		if repository == store.OriginArch {
			origin = originLocalCatalog
		}
		doc, err = docs.ResolveWithOptions(ctx, db, tool, opts)
	case errors.Is(err, store.ErrToolNotFound):
		// No está en el catálogo BlackArch: resolver en solo lectura contra
		// el estado local (pacman -Qi/-Si, PATH, man).
		var local docs.LocalDoc
		local, err = docs.NewResolver(nil, opts).ResolveLocal(ctx, name)
		if errors.Is(err, docs.ErrUnknownTool) {
			note := ""
			if errors.Is(err, docs.ErrPacmanUnavailable) {
				note = " (pacman no disponible: no se pudo comprobar los repos de Arch)"
			}
			return fmt.Errorf("%q no está en el catálogo BlackArch ni en el estado local (pacman, PATH, man)%s; probá \"blackarch-cli search %s\" o \"blackarch-cli update\": %w", name, note, name, err)
		}
		if err == nil {
			warnings = append(warnings, local.Warnings...)
		}
		tool, doc, origin, repository = local.Tool, local.Doc, local.Origin, local.Repository
	default:
		return fmt.Errorf("obtener herramienta: %w", err)
	}
	if err != nil {
		return fmt.Errorf("resolver documentación de %q: %w", name, err)
	}

	warnings = append(warnings, doc.Warnings...)
	if !jsonOutput {
		for _, w := range warnings {
			fmt.Fprintln(cmd.ErrOrStderr(), "Aviso:", textsafe.Sanitize(w))
		}
	}

	// El aviso de documentación generada por IA se muestra siempre que
	// aplique, sin importar --raw, --no-translate ni --lang: ningún flag
	// puede desactivarlo.
	if !jsonOutput && doc.Source == docs.SourceAIGenerated {
		warning := docs.AIGeneratedWarning
		if !plain {
			warning = aiWarningStyle.Render(warning)
		}
		fmt.Fprintln(out, warning)
		fmt.Fprintln(out)
	}

	content := doc.Content
	translated := false
	translateErr := ""

	if !showNoTranslate && !showOffline && doc.Source != docs.SourceAIGenerated && doc.Language != showLang {
		translate.Configure(db)
		translatedText, err := translate.Translate(ctx, doc.Content, showLang)
		if err != nil {
			translateErr = textsafe.Sanitize(err.Error())
			fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: no se pudo traducir el manual (%v); mostrando el original.\n", translateErr)
		} else {
			content = translatedText
			translated = true
		}
	}

	// La traducción (API/cache) también es texto externo: sanear antes de
	// cualquier salida (JSON, --raw o glamour).
	content = textsafe.Sanitize(content)

	if jsonOutput {
		warning := ""
		if doc.Source == docs.SourceAIGenerated {
			warning = docs.AIGeneratedWarning
		}
		payload := map[string]any{"tool": tool, "source": doc.Source, "origin": origin, "repository": repository, "content": content, "translated": translated, "warning": warning}
		if translateErr != "" {
			payload["translate_error"] = translateErr
		}
		if len(warnings) > 0 {
			payload["warnings"] = warnings
		}
		return writeJSON(cmd, payload)
	}

	fmt.Fprintln(out, showHeader(tool, doc.Source, origin, repository, translated, plain))

	if showRaw {
		fmt.Fprintln(out, content)
		return nil
	}

	renderMarkdown := render.Markdown
	if plain {
		renderMarkdown = render.PlainMarkdown
	}
	rendered, err := renderMarkdown(content, terminalWidth(out))
	if err != nil {
		return fmt.Errorf("renderizar manual: %w", err)
	}
	fmt.Fprint(out, rendered)

	return nil
}

// stdoutIsTerminal indica si out es una terminal; los tests la reemplazan.
var stdoutIsTerminal = func(out io.Writer) bool {
	f, ok := out.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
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

func showHeader(tool store.Tool, source, origin, repository string, translated, plain bool) string {
	labelStyle := lipgloss.NewStyle().Width(12)
	titleStyle := lipgloss.NewStyle()
	if !plain {
		labelStyle = labelStyle.Bold(true).Foreground(cliPalette.Accent)
		titleStyle = titleStyle.Bold(true).Foreground(cliPalette.Good)
	}

	translatedLabel := "No"
	if translated {
		translatedLabel = "Sí"
	}

	tool.Name, tool.Category, tool.Version = textsafe.Sanitize(tool.Name), textsafe.Sanitize(tool.Category), textsafe.Sanitize(tool.Version)
	lines := []string{
		titleStyle.Render(tool.Name),
		fmt.Sprintf("%s %s", labelStyle.Render("Categoría:"), orDash(tool.Category)),
		fmt.Sprintf("%s %s", labelStyle.Render("Versión:"), versionLabel(tool)),
		fmt.Sprintf("%s %s", labelStyle.Render("Repositorio:"), repoLabel(repository)),
		fmt.Sprintf("%s %s", labelStyle.Render("Origen:"), origin),
		fmt.Sprintf("%s %s", labelStyle.Render("Fuente:"), source),
		fmt.Sprintf("%s %s", labelStyle.Render("Traducido:"), translatedLabel),
	}

	return lipgloss.JoinVertical(lipgloss.Left, lines...)
}

// repoLabel nombra el repositorio de pacman del que sale la herramienta.
// repository es el origen del catálogo o el repo que informó pacman.
func repoLabel(repository string) string {
	switch repository {
	case store.OriginBlackArch:
		return "BlackArch"
	case store.OriginArch:
		return "repos oficiales de Arch"
	}
	return orDash(textsafe.Sanitize(repository))
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// versionLabel evita mostrar una versión vacía: las herramientas de Arch no
// guardan versión porque la fija el repo en cada momento.
func versionLabel(tool store.Tool) string {
	if tool.Version == "" {
		return "la que indique pacman"
	}
	return tool.Version
}
