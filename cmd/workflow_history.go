package cmd

import (
	"fmt"
	"sort"

	"github.com/huaritex/blackarch-cli/internal/evidenceqa"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
	"github.com/spf13/cobra"
	"strings"
)

func newWorkflowHistory() *cobra.Command {
	var dir string
	history := &cobra.Command{Use: "history", Short: "Consulta y compara resúmenes guardados de flujos locales"}
	history.PersistentFlags().StringVar(&dir, "engagement", "", "directorio del engagement")
	history.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if dir == "" {
			return fmt.Errorf("indicá --engagement")
		}
		return rootCmd.PersistentPreRunE(cmd, args)
	}
	history.AddCommand(
		&cobra.Command{Use: "list", Short: "Lista los resúmenes archivados", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				items, err := workhistory.List(cmd.Context(), dir)
				if err != nil {
					return err
				}
				if jsonOutput {
					return writeJSON(cmd, items)
				}
				out := cmd.OutOrStdout()
				if len(items) == 0 {
					fmt.Fprintln(out, "El engagement no tiene resúmenes guardados.")
				}
				for _, item := range items {
					fmt.Fprintf(out, "%s\t%s\t%q\t%d paquetes\n", item.StoredAt.Format("2006-01-02T15:04:05Z07:00"), item.ID, item.SourceName, item.Summary.Packets)
				}
				return nil
			}},
		&cobra.Command{Use: "show <id>", Short: "Muestra el resumen y la huella de su fuente", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				item, err := workhistory.Resolve(cmd.Context(), dir, args[0])
				if err != nil {
					return err
				}
				if jsonOutput {
					return writeJSON(cmd, item)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\nFuente %q · SHA256 %s\n", item.ID, item.SourceName, item.SourceSHA256)
				return printPCAPSummary(cmd, item.Summary)
			}},
		&cobra.Command{Use: "compare <antes> <después>", Short: "Compara dos resúmenes dentro del mismo engagement", Args: cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				before, err := workhistory.Resolve(cmd.Context(), dir, args[0])
				if err != nil {
					return err
				}
				after, err := workhistory.Resolve(cmd.Context(), dir, args[1])
				if err != nil {
					return err
				}
				comparison := workhistory.Compare(before, after)
				if jsonOutput {
					return writeJSON(cmd, comparison)
				}
				out := cmd.OutOrStdout()
				fmt.Fprintf(out, "Antes %s\nDespués %s\n", comparison.BeforeID, comparison.AfterID)
				fmt.Fprintf(out, "Paquetes %d → %d · Bytes capturados %d → %d · Bytes originales %d → %d · Truncados %d → %d\n",
					comparison.Packets.Before, comparison.Packets.After, comparison.CapturedBytes.Before, comparison.CapturedBytes.After,
					comparison.OriginalBytes.Before, comparison.OriginalBytes.After, comparison.TruncatedPackets.Before, comparison.TruncatedPackets.After)
				if !comparison.ComparableProtocols {
					fmt.Fprintln(out, "Los protocolos solo se comparan entre capturas con los mismos tipos de enlace compatibles.")
				}
				keys := make([]string, 0, len(comparison.Protocols))
				for key := range comparison.Protocols {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				for _, key := range keys {
					count := comparison.Protocols[key]
					fmt.Fprintf(out, "%q\t%d → %d\n", key, count.Before, count.After)
				}
				return nil
			}},
	)
	history.AddCommand(newHistoryAsk(&dir))
	return history
}

func newHistoryAsk(dir *string) *cobra.Command {
	var selection evidenceqa.Selection
	ask := &cobra.Command{
		Use:     "ask <pregunta>",
		Short:   "Responde consultas locales sobre resúmenes archivados y cita las fuentes",
		Example: "  blackarch-cli workflow history ask \"¿Qué protocolos aparecen?\" --engagement ./lab\n  blackarch-cli workflow history ask cambios --engagement ./lab --json",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			result, err := evidenceqa.Ask(cmd.Context(), *dir, strings.Join(args, " "), selection)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(cmd, result)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, textsafe.Sanitize(result.Answer))
			if len(result.Citations) > 0 && result.Selection == "latest_archived" {
				fmt.Fprintln(out, "Selección por orden de archivo en el historial.")
			}
			for _, citation := range result.Citations {
				fmt.Fprintf(out, "Fuente %q · referencia %s · SHA256 %s\n", citation.SourceName, citation.ID, citation.SourceSHA256)
			}
			return nil
		},
	}
	ask.Flags().StringVar(&selection.Entry, "entry", "", "ID del resumen para protocolos, paquetes o truncamiento")
	ask.Flags().StringVar(&selection.Before, "before", "", "ID anterior para cambios")
	ask.Flags().StringVar(&selection.After, "after", "", "ID posterior para cambios")
	return ask
}
