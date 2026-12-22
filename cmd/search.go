package cmd

import (
	"errors"
	"fmt"
	"github.com/huaritex/blackarch-cli/internal/capabilities"
	"slices"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/spf13/cobra"
)

var searchCategory string
var searchOrigin string
var searchCapabilities capabilityFilters

var searchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Busca herramientas en el catálogo por nombre, descripción o categoría",
	Long: "Busca herramientas en el catálogo local usando búsqueda de texto\n" +
		"completo sobre nombre, descripción y categoría, y muestra los\n" +
		"resultados en una tabla. Acepta guiones, sin acentos y sinónimos\n" +
		"básicos ES/EN (escáner, scanner). Con --category la búsqueda se limita\n" +
		"a esa categoría; el prefijo blackarch- es opcional. Si no hay\n" +
		"resultados se sugiere un término cercano. Las búsquedas quedan en el\n" +
		"historial y alimentan el autocompletado del filtro en el modo interactivo.",
	Example: "  blackarch-cli search wifi\n" +
		"  blackarch-cli search password --category blackarch-cracker\n" +
		"  blackarch-cli search password --category cracker",
	Args: cobra.ExactArgs(1),
	RunE: runSearch,
}

func init() {
	searchCmd.Flags().StringVar(&searchCategory, "category", "", "filtra los resultados a una categoría específica")
	searchCmd.Flags().StringVar(&searchOrigin, "origin", "", "filtra por repositorio de origen: blackarch o arch")
	searchCapabilities.flags(searchCmd)
	rootCmd.AddCommand(searchCmd)
}

// searchJSON es la salida de search --json. Results conserva el formato de
// cada herramienta; Suggestions queda vacío salvo sin resultados.
type searchJSON struct {
	Results      []store.Tool        `json:"results"`
	Suggestions  []string            `json:"suggestions"`
	Mode         string              `json:"mode,omitempty"`
	Warning      string              `json:"warning,omitempty"`
	Coverage     *capabilityCoverage `json:"capability_coverage,omitempty"`
	MatchSources map[string]string   `json:"match_sources,omitempty"`
}

type capabilityCoverage struct {
	CatalogTools  int `json:"catalog_tools"`
	CurrentCards  int `json:"current_cards"`
	MatchingCards int `json:"matching_cards"`
}

func runSearch(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			return errCatalogNotSynced
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	origin := strings.ToLower(strings.TrimSpace(searchOrigin))
	if origin != "" && origin != store.OriginBlackArch && origin != store.OriginArch {
		return fmt.Errorf("--origin %q inválido: usá %q o %q", searchOrigin, store.OriginBlackArch, store.OriginArch)
	}

	result, err := db.SearchDetailed(ctx, args[0], searchCategory)
	if err != nil {
		return fmt.Errorf("buscar herramientas: %w", err)
	}
	tools := result.Tools
	var accept func(store.Tool) bool
	var coverage *capabilityCoverage
	if result.Category != "" {
		accept = func(tool store.Tool) bool { return tool.Category == result.Category }
	}
	if origin != "" {
		byCategory := accept
		accept = func(tool store.Tool) bool {
			return (byCategory == nil || byCategory(tool)) && originOf(tool) == origin
		}
		tools = slices.DeleteFunc(tools, func(tool store.Tool) bool { return !accept(tool) })
		result.Suggestions = []string{}
	}
	input := strings.ToLower(strings.TrimSpace(searchCapabilities.input))
	output := strings.ToLower(strings.TrimSpace(searchCapabilities.output))
	if input != "" || output != "" {
		cards, err := capabilities.Load()
		if err != nil {
			return err
		}
		categoryMatches := accept
		accept = func(tool store.Tool) bool {
			return (categoryMatches == nil || categoryMatches(tool)) && capabilities.Matches(tool, cards, input, output)
		}
		catalog, err := db.ListTools(ctx)
		if err != nil {
			return err
		}
		coverage = &capabilityCoverage{}
		for _, tool := range catalog {
			if categoryMatches != nil && !categoryMatches(tool) {
				continue
			}
			coverage.CatalogTools++
			if capabilities.Matches(tool, cards, "", "") {
				coverage.CurrentCards++
			}
			if accept(tool) {
				coverage.MatchingCards++
			}
		}
		if !jsonOutput {
			fmt.Fprintf(cmd.ErrOrStderr(), "Cobertura de fichas: %d/%d vigentes; %d cumplen los filtros.\n",
				coverage.CurrentCards, coverage.CatalogTools, coverage.MatchingCards)
		}
		tools = slices.DeleteFunc(tools, func(tool store.Tool) bool { return !accept(tool) })
		result.Suggestions = []string{}
	}

	mode, warning := "", ""
	sources := make(map[string]string)
	if searchHybrid {
		if !validSimilarity(searchSemantic.minSimilarity) {
			return fmt.Errorf("--min-similarity debe estar entre -1 y 1")
		}
		mode = "lexical"
		ranked, hybridErr := searchSemantic.search(ctx, db, args[0], tools, accept, sources)
		if hybridErr == nil {
			tools = ranked
			result.Suggestions = []string{}
			mode = "hybrid"
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if hybridErr != nil {
			warning = fmt.Sprintf("se usó búsqueda textual: %v", hybridErr)
			if !jsonOutput {
				fmt.Fprintln(cmd.ErrOrStderr(), warning)
			}
		}
	} else if err := db.AddSearchHistory(ctx, args[0]); err != nil {
		return fmt.Errorf("guardar historial de búsqueda: %w", err)
	}

	if jsonOutput {
		if tools == nil {
			tools = []store.Tool{}
		}
		return writeJSON(cmd, searchJSON{Results: tools, Suggestions: result.Suggestions, Mode: mode, Warning: warning, Coverage: coverage, MatchSources: sources})
	}

	if len(tools) == 0 {
		fmt.Fprintln(out, "No se encontraron herramientas para esa búsqueda.")
		for _, s := range result.Suggestions {
			fmt.Fprintf(out, "¿Quisiste decir %q?\n", s)
		}
		return nil
	}

	rows := make([][]string, 0, len(tools))
	for _, t := range tools {
		row := []string{t.Name, t.Category, originOf(t), truncate(t.Description, descriptionMaxLen)}
		if mode == "hybrid" {
			row = append(row, sources[t.Name])
		}
		rows = append(rows, row)
	}

	headers := []string{"NOMBRE", "CATEGORÍA", "ORIGEN", "DESCRIPCIÓN"}
	if mode == "hybrid" {
		headers = append(headers, "COINCIDENCIA")
	}
	fmt.Fprintln(out, newTable(headers, rows))
	return nil
}

// originOf normaliza el origen: las filas anteriores a la columna cuentan
// como BlackArch.
func originOf(t store.Tool) string {
	if t.Origin == "" {
		return store.OriginBlackArch
	}
	return t.Origin
}
