package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

var searchCategory string

var searchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Busca herramientas en el catálogo por nombre, descripción o categoría",
	Long: "Busca herramientas en el catálogo local usando búsqueda de texto\n" +
		"completo sobre nombre, descripción y categoría, y muestra los\n" +
		"resultados en una tabla. Con --category la búsqueda se limita a esa\n" +
		"categoría. Las búsquedas quedan en el historial y alimentan el\n" +
		"autocompletado del filtro en el modo interactivo.",
	Example: "  blackarch-cli search wifi\n" +
		"  blackarch-cli search password --category cracker",
	Args: cobra.ExactArgs(1),
	RunE: runSearch,
}

func init() {
	searchCmd.Flags().StringVar(&searchCategory, "category", "", "filtra los resultados a una categoría específica")
	rootCmd.AddCommand(searchCmd)
}

func runSearch(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			fmt.Fprintln(out, errCatalogNotSynced)
			return nil
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	tools, err := db.Search(ctx, args[0], searchCategory)
	if err != nil {
		return fmt.Errorf("buscar herramientas: %w", err)
	}

	if err := db.AddSearchHistory(ctx, args[0]); err != nil {
		return fmt.Errorf("guardar historial de búsqueda: %w", err)
	}

	if len(tools) == 0 {
		fmt.Fprintln(out, "No se encontraron herramientas para esa búsqueda.")
		return nil
	}

	rows := make([][]string, 0, len(tools))
	for _, t := range tools {
		rows = append(rows, []string{t.Name, t.Category, truncate(t.Description, descriptionMaxLen)})
	}

	fmt.Fprintln(out, newTable([]string{"NOMBRE", "CATEGORÍA", "DESCRIPCIÓN"}, rows))
	return nil
}
