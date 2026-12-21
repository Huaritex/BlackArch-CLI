package cmd

import (
	"fmt"
	"time"

	"github.com/huaritex/blackarch-cli/internal/evidencebundle"
	"github.com/spf13/cobra"
)

func newEngagementEvidenceCommands() []*cobra.Command {
	provenance := &cobra.Command{Use: "provenance", Short: "Gestiona declaraciones de procedencia de evidencias"}
	add := &cobra.Command{
		Use: "add <directory> <nmap|pcap> <id>", Short: "Guarda el origen declarado y una nota opcional",
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			origin, _ := cmd.Flags().GetString("origin")
			note, _ := cmd.Flags().GetString("note")
			date, _ := cmd.Flags().GetString("captured-at")
			item := evidencebundle.Declaration{Origin: origin, Note: note}
			if date != "" {
				when, err := time.Parse(time.RFC3339, date)
				if err != nil {
					return fmt.Errorf("fecha declarada debe usar RFC3339: %w", err)
				}
				when = when.UTC()
				item.CapturedAt = &when
			}
			if err := evidencebundle.AddDeclaration(cmd.Context(), args[0], args[1], args[2], item); err != nil {
				return err
			}
			return showEvidenceProvenance(cmd, args)
		},
	}
	add.Flags().String("origin", "", "origen declarado por el operador")
	add.Flags().String("note", "", "nota opcional")
	add.Flags().String("captured-at", "", "fecha declarada de captura en RFC3339")
	provenance.AddCommand(add, &cobra.Command{
		Use: "show <directory> <nmap|pcap> <id>", Short: "Lee la procedencia declarada",
		Args: cobra.ExactArgs(3), RunE: showEvidenceProvenance,
	})
	export := &cobra.Command{
		Use: "export <directory> <destino.zip>", Short: "Exporta evidencias y un manifiesto de integridad",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			manifest, err := evidencebundle.Export(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(cmd, manifest)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Paquete %q generado con %d evidencias.\n", args[1], len(manifest.Items))
			return err
		},
	}
	verify := &cobra.Command{
		Use: "verify <paquete.zip>", Short: "Comprueba las huellas del paquete sin extraer archivos",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			manifest, err := evidencebundle.Verify(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(cmd, map[string]any{"verified": true, "manifest": manifest})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Integridad interna comprobada para %d evidencias.\n", len(manifest.Items))
			return err
		},
	}
	return []*cobra.Command{provenance, export, verify}
}

func showEvidenceProvenance(cmd *cobra.Command, args []string) error {
	note, err := evidencebundle.GetDeclaration(args[0], args[1], args[2])
	if err != nil {
		return err
	}
	if jsonOutput {
		return writeJSON(cmd, note)
	}
	out := cmd.OutOrStdout()
	if note == nil {
		_, err := fmt.Fprintln(out, "No hay una declaración de procedencia para esta referencia.")
		return err
	}
	if _, err := fmt.Fprintf(out, "Origen declarado %q\nRegistrado %s\n", note.Origin, note.RecordedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if note.CapturedAt != nil {
		fmt.Fprintf(out, "Fecha de captura declarada %s\n", note.CapturedAt.Format(time.RFC3339Nano))
	}
	if note.Note != "" {
		fmt.Fprintf(out, "Nota %q\n", note.Note)
	}
	return nil
}
