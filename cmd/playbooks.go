package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/huaritex/blackarch-cli/internal/input"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/localstate"
	"github.com/huaritex/blackarch-cli/internal/playbook"
)

// playbookTitleStyle follows the shared terminal palette.
var playbookTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(cliPalette.Good)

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
	if jsonOutput && playbooksInstall {
		return fmt.Errorf("--install requiere interacción; quitá --json")
	}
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

	if jsonOutput {
		return writeJSON(cmd, all)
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
	ctx := cmd.Context()
	out := cmd.OutOrStdout()

	p, ok, err := playbook.Get(slug)
	if err != nil {
		return fmt.Errorf("cargar playbooks: %w", err)
	}
	if !ok {
		return fmt.Errorf("no existe un playbook con slug %q", slug)
	}

	// El catálogo es opcional: "instalada" se decide con localstate (pacman/PATH),
	// no con el catálogo BlackArch (nmap viene de repos Arch).
	var catalog map[string]bool
	inCatalog := map[string]playbook.ResolvedStep{}
	db, err := openExistingDB(ctx)
	switch {
	case err == nil:
		defer db.Close()
		resolved, rerr := p.Resolve(ctx, db)
		if rerr != nil {
			return fmt.Errorf("resolver playbook: %w", rerr)
		}
		catalog = map[string]bool{}
		for _, r := range resolved {
			catalog[r.ToolName] = r.InCatalog
			inCatalog[r.ToolName] = r
		}
	case errors.Is(err, errCatalogNotSynced):
		if playbooksInstall {
			return errCatalogNotSynced
		}
	default:
		return fmt.Errorf("abrir base de datos: %w", err)
	}

	local, warnings, err := localstate.PlaybookStatusWithWarnings(ctx, p, install.Pacman{}, catalog)
	if err != nil {
		return fmt.Errorf("estado local del playbook: %w", err)
	}
	states := map[string]localstate.StepStatus{}
	for _, st := range local {
		states[st.Tool] = st
	}

	if jsonOutput {
		steps := make([]playbook.ResolvedStep, 0, len(p.Steps))
		for _, step := range p.Steps {
			if r, ok := inCatalog[step.Tool]; ok {
				r.Note = step.Note
				steps = append(steps, r)
			} else {
				steps = append(steps, playbook.ResolvedStep{ToolName: step.Tool, Note: step.Note})
			}
		}
		return writeJSON(cmd, map[string]any{"playbook": p, "steps": steps, "local": local, "catalog_synced": catalog != nil, "warnings": warnings})
	}
	fmt.Fprintln(out, playbookTitleStyle.Render(p.Name))
	if p.Description != "" {
		fmt.Fprintln(out, p.Description)
	}
	fmt.Fprintln(out)

	rows := make([][]string, 0, len(p.Steps))
	installable := installableTools(p, states, inCatalog)
	for i, step := range p.Steps {
		st := states[step.Tool]
		rows = append(rows, []string{strconv.Itoa(i + 1), step.Tool, stepStateLabel(st), truncate(step.Note, askReasonMaxLen)})
	}
	fmt.Fprintln(out, newTable([]string{"#", "HERRAMIENTA", "ESTADO", "MOTIVO"}, rows))
	if catalog == nil {
		fmt.Fprintln(out, "\nCatálogo sin sincronizar: los faltantes figuran como \"desconocida\" (ejecuta \"blackarch-cli update\").")
	}

	for _, w := range warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), "Aviso:", w)
	}

	if !playbooksInstall {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "Instalar todo: \"blackarch-cli playbooks %s --install\"\n", slug)
		return nil
	}

	return installPlaybookTools(cmd, installable)
}

// installableTools devuelve, sin duplicados y en orden, las herramientas que
// se pueden instalar: solo StateMissing confirmado. Las "unknown" (pacman no
// disponible) y las ausentes del catálogo se excluyen.
func installableTools(p playbook.Playbook, states map[string]localstate.StepStatus, inCatalog map[string]playbook.ResolvedStep) []string {
	var installable []string
	queued := map[string]bool{}
	for _, step := range p.Steps {
		if states[step.Tool].State == localstate.StateMissing && !queued[step.Tool] {
			queued[step.Tool] = true
			installable = append(installable, inCatalog[step.Tool].Tool.Name)
		}
	}
	return installable
}

func stepStateLabel(st localstate.StepStatus) string {
	switch st.State {
	case localstate.StateInstalled:
		return "instalada (" + st.Source + ")"
	case localstate.StateMissing:
		return "faltante (en catálogo)"
	case localstate.StateMissingNoCatalog:
		return "faltante (fuera del catálogo)"
	}
	return "desconocida"
}

func installPlaybookTools(cmd *cobra.Command, toolNames []string) error {
	out := cmd.OutOrStdout()

	if len(toolNames) == 0 {
		fmt.Fprintln(out, "No hay herramientas faltantes del catálogo local para instalar en este playbook.")
		return nil
	}

	if !install.Available() {
		return install.ErrPacmanUnavailable
	}

	fmt.Fprintln(out)
	fmt.Fprintf(out, "Se van a instalar %d herramientas: %s\n\n", len(toolNames), strings.Join(toolNames, ", "))
	fmt.Fprint(out, "¿Instalar todas vía pacman? [y/N]: ")

	reader := bufio.NewReader(cmd.InOrStdin())
	response, readErr := input.ReadLine(cmd.Context(), reader)
	if readErr != nil {
		return fmt.Errorf("leer confirmación: %w", readErr)
	}
	response = strings.TrimSpace(strings.ToLower(response))
	if response != "y" && response != "s" && response != "si" && response != "yes" {
		fmt.Fprintln(out, "Instalación cancelada.")
		return nil
	}

	fmt.Fprintln(out)
	if err := install.RunInteractiveMulti(cmd.Context(), toolNames, reader, out, cmd.ErrOrStderr()); err != nil {
		return err
	}

	fmt.Fprintln(out, "\nHerramientas instaladas correctamente.")
	return nil
}
