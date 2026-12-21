package cmd

import (
	"fmt"
	"slices"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/capabilities"
	"github.com/spf13/cobra"
)

type capabilityFilters struct {
	input, output string
}

func (f *capabilityFilters) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.input, "reads", "", "formato de entrada documentado (p. ej. pcap)")
	cmd.Flags().StringVar(&f.output, "writes", "", "formato de salida documentado (p. ej. json)")
}

func init() {
	var filters capabilityFilters
	var task, verification string
	var stale bool
	command := &cobra.Command{
		Use:   "capabilities [herramienta]",
		Short: "Consulta fichas de capacidades sin ejecutar herramientas",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			db, err := openExistingDB(ctx)
			if err != nil {
				return err
			}
			defer db.Close()
			cards, err := capabilities.Load()
			if err != nil {
				return err
			}

			input, output := strings.ToLower(strings.TrimSpace(filters.input)), strings.ToLower(strings.TrimSpace(filters.output))
			taskKey := strings.ToLower(strings.TrimSpace(task))
			if verification != "" && verification != capabilities.Documentation && verification != capabilities.BinaryTest {
				return fmt.Errorf("--verification admite documentation o binary_test")
			}
			if stale && (input != "" || output != "") {
				return fmt.Errorf("--stale no admite filtros de formato")
			}
			if len(args) == 1 {
				if input != "" || output != "" || taskKey != "" || verification != "" || stale {
					return fmt.Errorf("usá los filtros al listar fichas, sin indicar un nombre")
				}
				tool, err := db.GetTool(ctx, args[0])
				if err != nil {
					return err
				}
				entry := capabilities.Describe(tool, cards)
				if jsonOutput {
					return writeJSON(cmd, entry)
				}
				printCapability(cmd, entry)
				return nil
			}

			tools, err := db.ListTools(ctx)
			if err != nil {
				return err
			}
			entries := []capabilities.Entry{}
			for _, tool := range tools {
				entry := capabilities.Describe(tool, cards)
				if entry.Card == nil || (stale && entry.Status != "stale") {
					continue
				}
				if taskKey != "" && (!slices.Contains(entry.Card.Tasks, taskKey) || (!stale && entry.Status != "documented")) {
					continue
				}
				if verification != "" && entry.Card.Verification != verification {
					continue
				}
				if (input != "" || output != "") && !capabilities.Matches(tool, cards, input, output) {
					continue
				}
				entries = append(entries, entry)
			}
			if jsonOutput {
				return writeJSON(cmd, entries)
			}
			if len(entries) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No hay fichas que coincidan con los filtros.")
			}
			for _, entry := range entries {
				printCapability(cmd, entry)
			}
			return nil
		},
	}
	filters.flags(command)
	command.Flags().BoolVar(&stale, "stale", false, "lista fichas cuya versión ya no coincide con el catálogo")
	command.Flags().StringVar(&task, "task", "", "tarea documentada (p. ej. pcap-analysis o disk-forensics)")
	command.Flags().StringVar(&verification, "verification", "", "tipo de verificación: documentation o binary_test")
	rootCmd.AddCommand(command)
}

func printCapability(cmd *cobra.Command, entry capabilities.Entry) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "%s (%s)\n", entry.Tool.Name, entry.Tool.Version)
	if entry.Card == nil {
		fmt.Fprintln(out, "  Capacidades sin documentar.")
		return
	}
	card := entry.Card
	fmt.Fprintf(out, "  %s\n", card.Summary)
	if entry.Status == "stale" {
		fmt.Fprintf(out, "  Ficha de otra versión (%s). Los filtros no la consideran vigente.\n", card.Version)
	}
	fmt.Fprintf(out, "  Lee %s · Escribe %s · Privilegios desconocidos\n", formats(card.Inputs), formats(card.Outputs))
	if len(card.Tasks) > 0 {
		fmt.Fprintf(out, "  Tareas %s\n", strings.Join(card.Tasks, ", "))
	}
	if card.Verification == capabilities.BinaryTest {
		fmt.Fprintf(out, "  Comprobado con binario %q · prueba %s\n", card.TestedBinaryVersion, card.TestReference)
	} else {
		fmt.Fprintln(out, "  Verificación documental")
	}
	fmt.Fprintf(out, "  Fuente (%s) %s\n", card.Evidence, card.Source)
}

func formats(items []string) string {
	if len(items) == 0 {
		return "desconocido"
	}
	return strings.Join(items, ", ")
}
