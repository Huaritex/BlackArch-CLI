package cmd

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/input"
	"github.com/huaritex/blackarch-cli/internal/translate"
	"github.com/spf13/cobra"
)

const maxAIInputBytes = 1 << 20

func init() {
	assistCmd := &cobra.Command{
		Use: "assist [consulta]", Short: "Sugiere herramientas del catálogo; acepta una consulta por stdin",
		Long: "Recomienda herramientas reales del catálogo, igual que ask. Acepta texto por stdin.\n" +
			"BLACKARCH_AI_PROVIDER selecciona openrouter (default), claude, codex o auto.\n" +
			"Las sugerencias se muestran como texto y nunca se ejecutan.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := selectedProvider(cmd); err != nil {
				return err
			}
			query := strings.Join(args, " ")
			if len(args) == 0 {
				var err error
				query, err = readAIInput(cmd.Context(), cmd.InOrStdin())
				if err != nil {
					return err
				}
			}
			if len(query) > maxAIInputBytes {
				return fmt.Errorf("consulta supera el límite de %d bytes", maxAIInputBytes)
			}
			if strings.TrimSpace(query) == "" {
				return fmt.Errorf("assist requiere una consulta por argumentos o stdin")
			}
			return runAsk(cmd, []string{query})
		},
	}
	translateCmd := &cobra.Command{
		Use: "translate", Short: "Traduce texto de stdin conservando comandos y Markdown",
		Long: "Lee texto de stdin y devuelve su traducción. BLACKARCH_AI_PROVIDER selecciona\n" +
			"openrouter (default), claude, codex o auto. No ejecuta el contenido recibido.\n" +
			"No requiere catálogo y no guarda el texto de stdin en la base de datos.",
		Example: "  cat manual.md | blackarch-cli translate --lang es\n" +
			"  cat manual.md | BLACKARCH_AI_PROVIDER=codex blackarch-cli translate",
		Args: cobra.NoArgs,
		RunE: runTranslateInput,
	}
	translateCmd.Flags().String("lang", "es", "idioma de destino (ej. es, en, pt-BR)")
	addProviderFlag(assistCmd)
	addLocalAssistFlags(assistCmd)
	addProviderFlag(translateCmd)
	rootCmd.AddCommand(assistCmd, translateCmd)
}

func readAIInput(ctx context.Context, reader io.Reader) (string, error) {
	data, err := input.ReadAll(ctx, reader, int64(maxAIInputBytes+1))
	if err != nil {
		return "", fmt.Errorf("leer stdin: %w", err)
	}
	if len(data) > maxAIInputBytes {
		return "", fmt.Errorf("entrada supera el límite de %d bytes", maxAIInputBytes)
	}
	return string(data), nil
}

func runTranslateInput(cmd *cobra.Command, _ []string) error {
	provider, err := selectedProvider(cmd)
	if err != nil {
		return err
	}
	lang, err := cmd.Flags().GetString("lang")
	if err != nil {
		return err
	}
	if !validLanguage(lang) {
		return fmt.Errorf("idioma inválido %q: usar un código como es, en o pt-BR", lang)
	}
	input, err := readAIInput(cmd.Context(), cmd.InOrStdin())
	if err != nil {
		return err
	}
	if strings.TrimSpace(input) == "" {
		return fmt.Errorf("translate requiere texto por stdin")
	}
	translator := translate.New(nil)
	translator.Provider = provider
	result, err := translator.Translate(cmd.Context(), input, lang)
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, struct {
			Language string `json:"language"`
			Text     string `json:"text"`
		}{lang, result})
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), result)
	return err
}

func validLanguage(lang string) bool {
	if len(lang) < 2 || len(lang) > 16 {
		return false
	}
	for _, r := range lang {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' {
			return false
		}
	}
	return !strings.HasPrefix(lang, "-") && !strings.HasSuffix(lang, "-") && !strings.Contains(lang, "--")
}

func addProviderFlag(command *cobra.Command) {
	command.Flags().String("provider", "", "proveedor para esta invocación: openrouter, claude, codex o auto")
}

func selectedProvider(command *cobra.Command) (string, error) {
	flag := command.Flags().Lookup("provider")
	if flag == nil || !flag.Changed {
		return "", nil
	}
	value := flag.Value.String()
	switch value {
	case "openrouter", "claude", "codex", "auto":
		return value, nil
	default:
		return "", fmt.Errorf("proveedor %q inválido: usá openrouter, claude, codex o auto", value)
	}
}
