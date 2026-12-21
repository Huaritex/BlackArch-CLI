package cmd

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/localstate"
	"github.com/huaritex/blackarch-cli/internal/playbook"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var statusAll, statusInstalled, statusMissing, statusSummary bool

func init() {
	c := &cobra.Command{
		Use:   "status [playbook]",
		Short: "Detecta herramientas, faltantes y capacidades locales",
		Long: "Con <playbook> evalúa solo sus herramientas (no requiere catálogo).\n" +
			"Sin argumento muestra un resumen y los faltantes por playbook; usa\n" +
			"--all para listar todo el catálogo.",
		Args: cobra.MaximumNArgs(1),
		RunE: runStatus,
	}
	c.Flags().BoolVar(&statusAll, "all", false, "lista todas las herramientas")
	c.Flags().BoolVar(&statusInstalled, "installed", false, "solo herramientas instaladas")
	c.Flags().BoolVar(&statusMissing, "missing", false, "solo herramientas faltantes")
	c.Flags().BoolVar(&statusSummary, "summary", false, "solo conteos")
	c.MarkFlagsMutuallyExclusive("all", "installed", "missing", "summary")
	rootCmd.AddCommand(c)
}

func statusFilter() string {
	switch {
	case statusInstalled:
		return localstate.FilterInstalled
	case statusMissing:
		return localstate.FilterMissing
	case statusSummary:
		return localstate.FilterSummary
	}
	return localstate.FilterAll
}

// statusFlagsSet validates exclusivity even when flags are set programmatically
// (cobra only checks them when parsing argv).
func statusFlagsSet() error {
	n := 0
	for _, f := range []bool{statusAll, statusInstalled, statusMissing, statusSummary} {
		if f {
			n++
		}
	}
	if n > 1 {
		return errors.New("--all, --installed, --missing y --summary son mutuamente excluyentes")
	}
	return nil
}

func runStatus(cmd *cobra.Command, args []string) error {
	if err := statusFlagsSet(); err != nil {
		return err
	}
	books, err := playbook.All()
	if err != nil {
		return fmt.Errorf("cargar playbooks: %w", err)
	}
	single := len(args) > 0
	if single {
		b, ok, e := playbook.Get(args[0])
		if e != nil {
			return fmt.Errorf("cargar playbooks: %w", e)
		}
		if !ok {
			return fmt.Errorf("playbook desconocido: %s", args[0])
		}
		books = []playbook.Playbook{b}
	}
	// Con un playbook solo se evalúan sus herramientas: el catálogo no hace falta.
	names := []string{}
	catalogKnown := true
	if !single {
		db, e := openExistingDB(cmd.Context())
		switch {
		case e == nil:
			defer db.Close()
			tools, e := db.ListTools(cmd.Context())
			if e != nil {
				return fmt.Errorf("listar catálogo: %w", e)
			}
			for _, t := range tools {
				names = append(names, t.Name)
			}
		case errors.Is(e, errCatalogNotSynced):
			catalogKnown = false
		default:
			return e
		}
	}
	state, err := localstate.Detect(cmd.Context(), names, books, install.Pacman{})
	if err != nil {
		return fmt.Errorf("detectar estado local: %w", err)
	}
	if !catalogKnown {
		state.Warnings = append(state.Warnings, "catálogo sin sincronizar: inventario limitado a herramientas de playbooks")
	}
	if jsonOutput {
		return writeJSON(cmd, state.Filter(statusFilter()))
	}
	out := cmd.OutOrStdout()
	if single {
		renderPlaybookStatus(out, books[0], state, statusFilter())
	} else {
		renderGlobalStatus(out, books, state)
	}
	for _, w := range state.Warnings {
		fmt.Fprintln(cmd.ErrOrStderr(), "Aviso:", w)
	}
	return nil
}

func renderPlaybookStatus(out io.Writer, b playbook.Playbook, s localstate.Snapshot, filter string) {
	byName := map[string]localstate.Tool{}
	for _, t := range s.Tools {
		byName[t.Name] = t
	}
	fmt.Fprintln(out, strings.ToUpper(b.Slug))
	seen := map[string]bool{}
	for _, step := range b.Steps {
		if seen[step.Tool] {
			continue
		}
		seen[step.Tool] = true
		t := byName[step.Tool]
		if (filter == localstate.FilterInstalled && !t.Installed) || (filter == localstate.FilterMissing && t.Installed) || filter == localstate.FilterSummary {
			continue
		}
		mark, label := "✗", "Faltante"
		switch {
		case t.Installed:
			mark, label = "✓", "Instalada"
			if t.Source == "executable" && t.Path != "" {
				label += " (" + textsafe.Sanitize(t.Path) + ")"
			}
		case t.Unknown:
			mark, label = "?", "Desconocida (pacman no disponible)"
		}
		fmt.Fprintf(out, "%s %s  %s\n", mark, step.Tool, label)
	}
	missing := s.Missing[b.Slug]
	if len(missing) == 0 {
		fmt.Fprintln(out, "Listo para ejecutar.")
		return
	}
	fmt.Fprintf(out, "Faltan %d: %s\n", len(missing), strings.Join(missing, ", "))
}

func renderGlobalStatus(out io.Writer, books []playbook.Playbook, s localstate.Snapshot) {
	switch {
	case statusAll || statusInstalled || statusMissing:
		rows := [][]string{}
		for _, t := range s.Filter(statusFilter()).Tools {
			status, source := "faltante", t.Source
			switch {
			case t.Installed:
				status = "instalada"
				if t.Source == "executable" && t.Path != "" {
					source += " (" + textsafe.Sanitize(t.Path) + ")"
				}
			case t.Unknown:
				status = "desconocida"
			}
			rows = append(rows, []string{t.Name, status, source})
		}
		fmt.Fprintln(out, newTable([]string{"HERRAMIENTA", "ESTADO", "FUENTE"}, rows))
	default:
		fmt.Fprintf(out, "Herramientas: %d (instaladas %d, faltantes %d", s.Summary.Total, s.Summary.Installed, s.Summary.Missing)
		if s.Summary.Unknown > 0 {
			fmt.Fprintf(out, ", de ellas %d sin confirmar", s.Summary.Unknown)
		}
		fmt.Fprintln(out, ")")
	}
	slugs := make([]string, 0, len(books))
	for _, b := range books {
		slugs = append(slugs, b.Slug)
	}
	sort.Strings(slugs)
	for _, slug := range slugs {
		m := s.Missing[slug]
		if statusSummary || statusAll || statusInstalled || statusMissing || len(m) == 0 {
			fmt.Fprintf(out, "%s: %d faltantes\n", slug, len(m))
			continue
		}
		fmt.Fprintf(out, "%s: %d faltantes (%s)\n", slug, len(m), strings.Join(m, ", "))
	}
	fmt.Fprintf(out, "Modo monitor: %s\n", s.MonitorSupport)
	if statusSummary {
		return
	}
	for _, i := range s.Interfaces {
		fmt.Fprintf(out, "%s: up=%t wireless=%t monitor=%t %v\n", i.Name, i.Up, i.Wireless, i.MonitorActive, i.Addresses)
	}
}
