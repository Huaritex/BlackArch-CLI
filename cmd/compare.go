package cmd

import (
	"fmt"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"io"
	"os/exec"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/capabilities"
	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/localstate"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/spf13/cobra"
)

type comparedTool struct {
	capabilities.Entry
	Local            localstate.Tool `json:"local"`
	InstalledVersion string          `json:"installed_version,omitempty"`
}

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:     "compare <herramienta> <herramienta> [más...]",
		Short:   "Compara capacidades documentadas y disponibilidad local",
		Example: "  blackarch-cli compare packetq pcapfix --json",
		Args:    cobra.MinimumNArgs(2),
		RunE:    runCompare,
	})
}

func runCompare(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()
	names := make([]string, 0, len(args))
	seen := make(map[string]bool, len(args))
	for _, arg := range args {
		name := strings.TrimSpace(arg)
		if name == "" || seen[name] {
			return fmt.Errorf("nombre vacío o repetido en la comparación: %q", name)
		}
		seen[name] = true
		names = append(names, name)
	}
	db, err := openExistingDB(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	cards, err := capabilities.Load()
	if err != nil {
		return err
	}
	results := make([]comparedTool, 0, len(names))
	for _, name := range names {
		tool, err := db.GetTool(ctx, name)
		if err != nil {
			return fmt.Errorf("comparar %q: %w", name, err)
		}
		results = append(results, comparedTool{Entry: capabilities.Describe(tool, cards)})
	}

	versions, packageErr := (install.Pacman{}).InstalledVersions(ctx)
	packages := make([]string, 0, len(versions))
	for name := range versions {
		packages = append(packages, name)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	snapshot := localstate.Inventory(names, nil, packages, packageErr == nil, exec.LookPath)
	byName := make(map[string]localstate.Tool, len(snapshot.Tools))
	for _, tool := range snapshot.Tools {
		byName[tool.Name] = tool
	}
	for i := range results {
		results[i].Local = byName[results[i].Tool.Name]
		results[i].InstalledVersion = versions[results[i].Tool.Name]
	}
	if jsonOutput {
		return writeJSON(cmd, map[string]any{"tools": results})
	}
	return printComparison(cmd, results)
}

func printComparison(cmd *cobra.Command, results []comparedTool) error {
	return renderComparison(cmd.OutOrStdout(), results, terminalWidth(cmd.OutOrStdout()))
}

func renderComparison(out io.Writer, results []comparedTool, width int) error {
	rows := make([][]string, 0, len(results))
	for _, entry := range results {
		input, output, privileges := "desconocido", "desconocido", "desconocido"
		status := "sin ficha"
		switch entry.Status {
		case "documented":
			status = "vigente"
			input, output = formats(entry.Card.Inputs), formats(entry.Card.Outputs)
			if entry.Card.Privileges != "" && entry.Card.Privileges != "unknown" {
				privileges = entry.Card.Privileges
			}
		case "stale":
			status = "histórica (" + entry.Card.Version + ")"
		}
		installed := "no detectada"
		switch {
		case entry.Local.Installed && entry.Local.Source == "package":
			installed = "paquete local"
		case entry.Local.Installed:
			installed = "ejecutable en PATH"
		case entry.Local.Unknown:
			installed = "desconocido"
		}
		localVersion := "desconocida"
		if entry.InstalledVersion != "" {
			localVersion = safeCell(entry.InstalledVersion, 80)
		}
		rows = append(rows, []string{
			entry.Tool.Name, entry.Tool.Category, entry.Tool.Version, localVersion, installed, status, input, output, privileges,
		})
	}
	headers := []string{"Herramienta", "Categoría", "Versión catálogo", "Versión instalada", "Estado local", "Ficha", "Lee", "Escribe", "Privilegios"}
	table := newTable(headers, rows).String()
	wide := lipgloss.Width(table) <= width
	if wide {
		fmt.Fprintln(out, table)
	}
	for i, entry := range results {
		var detail strings.Builder
		if !wide {
			fmt.Fprintln(&detail, entry.Tool.Name)
			for j := 1; j < len(headers); j++ {
				fmt.Fprintf(&detail, "  %s  %s\n", headers[j], rows[i][j])
			}
		}
		description, source := entry.Tool.Description, entry.Tool.Homepage
		if entry.Status == "documented" {
			description = entry.Card.Summary
		}
		if entry.Card != nil {
			source = entry.Card.Source
		}
		fmt.Fprintf(&detail, "  %s\n", textsafe.Sanitize(description))
		if source != "" {
			fmt.Fprintf(&detail, "  Fuente %s\n", textsafe.Sanitize(source))
		}
		if _, err := fmt.Fprintln(out, ansi.Hardwrap(strings.TrimRight(detail.String(), "\n"), width, true)); err != nil {
			return err
		}
		if !wide && i+1 < len(results) {
			fmt.Fprintln(out)
		}
	}
	return nil
}
