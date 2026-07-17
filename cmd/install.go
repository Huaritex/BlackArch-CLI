package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/store"
)

var installCmd = &cobra.Command{
	Use:   "install <tool>",
	Short: "Instala una herramienta del catálogo vía pacman",
	Long: "Instala una herramienta del catálogo ejecutando\n" +
		"\"sudo pacman -S <tool>\" como subproceso, con el output en vivo.\n" +
		"Antes de instalar muestra el nombre y la descripción de la\n" +
		"herramienta y pide confirmación; sudo pedirá tu contraseña por la\n" +
		"terminal como de costumbre. Requiere pacman y sudo disponibles\n" +
		"(Arch/BlackArch Linux).",
	Example: "  blackarch-cli install cupp",
	Args:    cobra.ExactArgs(1),
	RunE:    runInstall,
}

func init() {
	rootCmd.AddCommand(installCmd)
}

func runInstall(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()
	name := args[0]

	if !install.Available() {
		fmt.Fprintln(out, "pacman no está disponible en este sistema (¿no es Arch/BlackArch Linux?); no se puede instalar.")
		return nil
	}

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

	fmt.Fprintf(out, "%s\n%s\n\n", tool.Name, tool.Description)
	fmt.Fprint(out, "¿Instalar vía pacman? [y/N]: ")

	reader := bufio.NewReader(cmd.InOrStdin())
	response, _ := reader.ReadString('\n')
	response = strings.TrimSpace(strings.ToLower(response))
	if response != "y" && response != "s" && response != "si" && response != "yes" {
		fmt.Fprintln(out, "Instalación cancelada.")
		return nil
	}

	fmt.Fprintln(out)
	if err := install.RunInteractive(ctx, tool.Name, cmd.InOrStdin(), out, cmd.ErrOrStderr()); err != nil {
		return err
	}

	fmt.Fprintf(out, "\n%s instalado correctamente.\n", tool.Name)
	return nil
}
