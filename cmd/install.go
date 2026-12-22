package cmd

import (
	"errors"
	"fmt"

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
		"(Arch/BlackArch Linux). Las confirmaciones por tubería no se aceptan:\n" +
		"--yes omite solo la pregunta de blackarch-cli, nunca las de sudo o\n" +
		"pacman. Cada instalación queda en install-audit.jsonl, dentro del\n" +
		"directorio de configuración.",
	Example: "  blackarch-cli install cupp",
	Args:    cobra.ExactArgs(1),
	RunE:    runInstall,
}

func init() {
	installCmd.Flags().Bool("yes", false, "omite la pregunta previa (obligatorio si stdin no es una terminal); sudo y pacman siguen confirmando en la terminal")
	rootCmd.AddCommand(installCmd)
}

func runInstall(cmd *cobra.Command, args []string) error {
	if jsonOutput {
		return fmt.Errorf("install requiere interacción; quitá --json")
	}
	ctx := cmd.Context()
	out := cmd.OutOrStdout()
	name := args[0]

	if !install.Available() {
		return install.ErrPacmanUnavailable
	}

	db, err := openExistingDB(ctx)
	if err != nil {
		if errors.Is(err, errCatalogNotSynced) {
			return errCatalogNotSynced
		}
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer db.Close()

	tool, err := db.GetTool(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrToolNotFound) {
			return err
		}
		return fmt.Errorf("obtener herramienta: %w", err)
	}

	fmt.Fprintf(out, "%s\n%s\n", tool.Name, tool.Description)
	if tool.Origin == store.OriginArch {
		fmt.Fprintln(out, "Repositorio: repos oficiales de Arch (no es un paquete de BlackArch).")
	}
	fmt.Fprintln(out)
	assumeYes, _ := cmd.Flags().GetBool("yes")
	installed, err := confirmAndInstall(cmd, []string{tool.Name}, "¿Instalar vía pacman? [y/N]: ", assumeYes)
	if err != nil || !installed {
		return err
	}

	fmt.Fprintf(out, "\n%s instalado correctamente.\n", tool.Name)
	return nil
}
