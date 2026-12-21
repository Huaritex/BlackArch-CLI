package cmd

import (
	"errors"
	"fmt"

	"github.com/huaritex/blackarch-cli/internal/store"
	"github.com/spf13/cobra"
)

var favoritesRemove string

var favoritesCmd = &cobra.Command{
	Use:   "favorites",
	Short: "Lista las herramientas marcadas como favoritas",
	Long: "Lista en una tabla las herramientas que marcaste como favoritas\n" +
		"(con la tecla f en el modo interactivo). Con --remove quita una\n" +
		"herramienta de favoritos en lugar de listar.",
	Example: "  blackarch-cli favorites\n" +
		"  blackarch-cli favorites --remove cupp",
	Args: cobra.NoArgs,
	RunE: runFavorites,
}

func init() {
	favoritesCmd.Flags().StringVar(&favoritesRemove, "remove", "", "quita la herramienta indicada de favoritos en lugar de listar")
	rootCmd.AddCommand(favoritesCmd)
}

func runFavorites(cmd *cobra.Command, args []string) error {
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

	if favoritesRemove != "" {
		if err := db.RemoveFavorite(ctx, favoritesRemove); err != nil {
			return fmt.Errorf("quitar favorito: %w", err)
		}
		if jsonOutput {
			return writeJSON(cmd, map[string]string{"removed": favoritesRemove})
		}
		fmt.Fprintf(out, "%s quitado de favoritos.\n", favoritesRemove)
		return nil
	}

	tools, err := db.ListFavoriteTools(ctx)
	if err != nil {
		return fmt.Errorf("listar favoritos: %w", err)
	}

	if jsonOutput {
		if tools == nil {
			tools = []store.Tool{}
		}
		return writeJSON(cmd, tools)
	}

	if len(tools) == 0 {
		fmt.Fprintln(out, "No hay herramientas marcadas como favoritas todavía.")
		return nil
	}

	rows := make([][]string, 0, len(tools))
	for _, t := range tools {
		rows = append(rows, []string{t.Name, t.Category, truncate(t.Description, descriptionMaxLen)})
	}

	fmt.Fprintln(out, newTable([]string{"NOMBRE", "CATEGORÍA", "DESCRIPCIÓN"}, rows))
	return nil
}
