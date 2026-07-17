package cmd

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
)

var categoriesCmd = &cobra.Command{
	Use:   "categories",
	Short: "Lista todas las categorías del catálogo con su cantidad de herramientas",
	Long: "Muestra una tabla con todas las categorías del catálogo local de\n" +
		"BlackArch (webapp, forensic, cracker, etc.) y cuántas herramientas\n" +
		"contiene cada una. Útil como punto de partida antes de buscar o\n" +
		"filtrar con \"blackarch-cli search --category\".",
	Example: "  blackarch-cli categories",
	Args:    cobra.NoArgs,
	RunE:    runCategories,
}

func init() {
	rootCmd.AddCommand(categoriesCmd)
}

func runCategories(cmd *cobra.Command, args []string) error {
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

	categories, err := db.ListCategories(ctx)
	if err != nil {
		return fmt.Errorf("listar categorías: %w", err)
	}

	if len(categories) == 0 {
		fmt.Fprintln(out, "No hay categorías registradas todavía.")
		return nil
	}

	rows := make([][]string, 0, len(categories))
	for _, c := range categories {
		rows = append(rows, []string{c.Name, strconv.Itoa(c.ToolCount)})
	}

	fmt.Fprintln(out, newTable([]string{"CATEGORÍA", "HERRAMIENTAS"}, rows))
	return nil
}
