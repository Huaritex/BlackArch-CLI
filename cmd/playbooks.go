package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/playbook"
)

// playbookTitleStyle es consistente con titleStyle en cmd/show.go (mismo
// color, #04B575), que es una variable local a showHeader y no se puede
// reusar directamente.
var playbookTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#04B575"))

var playbooksInstall bool

var playbooksCmd = &cobra.Command{
	Use:   "playbooks [slug]",
	Short: "Lista o muestra colecciones curadas de herramientas por tarea",
	Long: "Sin argumentos, lista los playbooks disponibles: colecciones\n" +
		"curadas y ordenadas de herramientas del catálogo para una tarea\n" +
		"concreta (ej. auditoría WiFi, recon web), embebidas en el binario.\n" +
		"Con <slug>, muestra sus pasos con el motivo de cada herramienta y\n" +
		"si está en el catálogo local (BlackArch puede haber renombrado o\n" +
		"discontinuado alguna). Con --install además instala de una todas\n" +
		"las herramientas del playbook que sí estén en catálogo, vía\n" +
		"pacman, tras confirmar.",
	Example: "  blackarch-cli playbooks\n" +
		"  blackarch-cli playbooks wifi-audit\n" +
		"  blackarch-cli playbooks wifi-audit --install",
	Args: cobra.MaximumNArgs(1),
	RunE: runPlaybooks,
}

func init() {
	playbooksCmd.Flags().BoolVar(&playbooksInstall, "install", false, "instala todas las herramientas del playbook (requiere <slug>)")
	rootCmd.AddCommand(playbooksCmd)
}

func runPlaybooks(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		if playbooksInstall {
			return fmt.Errorf("--install requiere indicar un playbook: \"blackarch-cli playbooks <slug> --install\"")
		}
		return listPlaybooks(cmd)
	}
	return showPlaybook(cmd, args[0])
}

func listPlaybooks(cmd *cobra.Command) error {
	out := cmd.OutOrStdout()

	all, err := playbook.All()
	if err != nil {
		return fmt.Errorf("cargar playbooks: %w", err)
	}

	rows := make([][]string, 0, len(all))
	for _, p := range all {
		rows = append(rows, []string{p.Slug, truncate(p.Description, descriptionMaxLen), strconv.Itoa(len(p.Steps))})
	}

	fmt.Fprintln(out, newTable([]string{"SLUG", "DESCRIPCIÓN", "PASOS"}, rows))
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Ver el detalle: \"blackarch-cli playbooks <slug>\"")
	return nil
}

func showPlaybook(cmd *cobra.Command, slug string) error {
	ctx := context.Background()
	out := cmd.OutOrStdout()

	p, ok, err := playbook.Get(slug)
	if err != nil {
		return fmt.Errorf("cargar playbooks: %w", err)
	}
	if !ok {
		fmt.Fprintf(out, "No existe un playbook con slug %q. Corré \"blackarch-cli playbooks\" para ver los disponibles.\n", slug)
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

	resolved, err := p.Resolve(ctx, db)
	if err != nil {
		return fmt.Errorf("resolver playbook: %w", err)
	}

	fmt.Fprintln(out, playbookTitleStyle.Render(p.Name))
	if p.Description != "" {
		fmt.Fprintln(out, p.Description)
	}
	fmt.Fprintln(out)

	rows := make([][]string, 0, len(resolved))
	var installable []string
	for i, step := range resolved {
		status := "en catálogo"
		if step.InCatalog {
			installable = append(installable, step.Tool.Name)
		} else {
			status = "no encontrada"
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), step.ToolName, status, truncate(step.Note, askReasonMaxLen)})
	}
	fmt.Fprintln(out, newTable([]string{"#", "HERRAMIENTA", "ESTADO", "MOTIVO"}, rows))

	if !playbooksInstall {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "Instalar todo: \"blackarch-cli playbooks %s --install\"\n", slug)
		return nil
	}

	return installPlaybookTools(cmd, installable)
}

func installPlaybookTools(cmd *cobra.Command, toolNames []string) error {
	out := cmd.OutOrStdout()

	if len(toolNames) == 0 {
		fmt.Fprintln(out, "Ninguna herramienta de este playbook está en el catálogo local; no hay nada para instalar.")
		return nil
	}

	if !install.Available() {
		fmt.Fprintln(out, "pacman no está disponible en este sistema (¿no es Arch/BlackArch Linux?); no se puede instalar.")
		return nil
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Se van a instalar %d herramientas: %s\n\n", len(toolNames), strings.Join(toolNames, ", "))
	fmt.Fprint(out, "¿Instalar todas vía pacman? [y/N]: ")

	reader := bufio.NewReader(cmd.InOrStdin())
	response, _ := reader.ReadString('\n')
	response = strings.TrimSpace(strings.ToLower(response))
	if response != "y" && response != "s" && response != "si" && response != "yes" {
		fmt.Fprintln(out, "Instalación cancelada.")
		return nil
	}

	fmt.Fprintln(out)
	if err := install.RunInteractiveMulti(context.Background(), toolNames, cmd.InOrStdin(), out, cmd.ErrOrStderr()); err != nil {
		return err
	}

	fmt.Fprintln(out, "\nHerramientas instaladas correctamente.")
	return nil
}
