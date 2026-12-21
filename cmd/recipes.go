package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/recipes"
	"github.com/spf13/cobra"
)

func init() {
	command := &cobra.Command{Use: "recipes", Short: "Explora ejercicios guiados con datos sintéticos", Args: cobra.NoArgs, RunE: listRecipes}
	command.AddCommand(
		&cobra.Command{Use: "list", Short: "Lista las recetas", Args: cobra.NoArgs, RunE: listRecipes},
		&cobra.Command{Use: "show <receta>", Short: "Muestra pasos y resultados esperados", Args: cobra.ExactArgs(1), RunE: showRecipe},
		&cobra.Command{Use: "verify <receta>", Short: "Compara la salida real con la documentada", Args: cobra.ExactArgs(1), RunE: verifyRecipe},
		&cobra.Command{Use: "sample <receta> <destino>", Short: "Exporta la captura sintética a un archivo nuevo", Args: cobra.ExactArgs(2), RunE: exportRecipeSample},
	)
	rootCmd.AddCommand(command)
}

func listRecipes(cmd *cobra.Command, _ []string) error {
	items := recipes.List()
	if jsonOutput {
		return writeJSON(cmd, items)
	}
	rows := make([][]string, 0, len(items))
	for _, item := range items {
		rows = append(rows, []string{item.ID, item.Title})
	}
	_, err := fmt.Fprintln(cmd.OutOrStdout(), newTable([]string{"RECETA", "TÍTULO"}, rows))
	return err
}

func showRecipe(cmd *cobra.Command, args []string) error {
	r, err := recipes.Get(args[0])
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, r)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s\n%s\n\n", r.Title, r.Objective)
	fmt.Fprintf(out, "Datos de ejemplo sintéticos. Podés comprobar la receta con blackarch-cli recipes verify %s.\n\n", r.ID)
	for i, step := range r.Steps {
		fmt.Fprintf(out, "%d. %s\n", i+1, step)
	}
	e := r.Expected
	fmt.Fprintf(out, "\nResultado esperado\nPaquetes %d · Capturados %d bytes · Originales %d bytes · Truncados %d\n",
		e.Packets, e.CapturedBytes, e.OriginalBytes, e.TruncatedPackets)
	keys := make([]string, 0, len(e.Protocols))
	for key := range e.Protocols {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(out, "%s\t%d\n", key, e.Protocols[key])
	}
	_, err = fmt.Fprintln(out, "\n"+r.Interpretation)
	return err
}

func verifyRecipe(cmd *cobra.Command, args []string) error {
	r, err := recipes.Get(args[0])
	if err != nil {
		return err
	}
	actual, err := r.Verify(cmd.Context())
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, map[string]any{"recipe": r.ID, "verified": true, "expected": r.Expected, "actual": actual})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Receta %s verificada. El resumen coincide con los valores documentados.\n", r.ID)
	return err
}

func exportRecipeSample(cmd *cobra.Command, args []string) error {
	r, err := recipes.Get(args[0])
	if err != nil {
		return err
	}
	path := args[1]
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("indicá un archivo de destino")
	}
	// Publish the completed sample with a hard link, which fails if the
	// requested destination already exists, including a dangling symlink.
	file, err := os.CreateTemp(filepath.Dir(path), ".blackarch-recipe-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	_, writeErr := file.Write(r.Sample())
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	if err := os.Link(tempPath, path); err != nil {
		return fmt.Errorf("publicar ejemplo %q: %w", path, err)
	}
	if jsonOutput {
		return writeJSON(cmd, map[string]string{"recipe": r.ID, "file": path})
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Captura sintética guardada en %q.\n", path)
	return err
}
