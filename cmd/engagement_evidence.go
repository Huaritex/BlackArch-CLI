package cmd

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/evidencebundle"
	"github.com/huaritex/blackarch-cli/internal/signing"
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
			var signer *signing.Signer
			if sign, _ := cmd.Flags().GetBool("sign"); sign {
				keyPath, _ := cmd.Flags().GetString("key")
				if keyPath == "" {
					var err error
					if keyPath, err = signing.DefaultKeyPath(); err != nil {
						return err
					}
				}
				var err error
				if signer, err = signing.LoadSigner(keyPath); err != nil {
					return err
				}
			}
			manifest, err := evidencebundle.ExportSigned(cmd.Context(), args[0], args[1], signer)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(cmd, manifest)
			}
			if signer != nil {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Paquete %q generado con %d evidencias, firmado (clave %s).\n", args[1], len(manifest.Items), signing.KeyID(signer.Public()))
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Paquete %q generado con %d evidencias (sin firma).\n", args[1], len(manifest.Items))
			return err
		},
	}
	verify := &cobra.Command{
		Use: "verify <paquete.zip>", Short: "Comprueba las huellas del paquete sin extraer archivos",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// "Se pidió comprobar" lo decide la presencia del flag: un --audit
			// vacío (variable sin definir) no debe saltarse la comprobación.
			auditDir, _ := cmd.Flags().GetString("audit")
			if cmd.Flags().Changed("audit") && auditDir == "" {
				return fmt.Errorf("--audit requiere el directorio del engagement")
			}
			opts := evidencebundle.Options{}
			opts.RequireSignature, _ = cmd.Flags().GetBool("require-signature")
			pubPath, _ := cmd.Flags().GetString("pubkey")
			if cmd.Flags().Changed("pubkey") && pubPath == "" {
				return fmt.Errorf("--pubkey requiere la ruta de la clave pública esperada")
			}
			if pubPath != "" {
				pub, err := signing.LoadPublic(pubPath)
				if err != nil {
					return err
				}
				opts.TrustedKey = pub
			}
			res, err := evidencebundle.VerifyWith(cmd.Context(), args[0], opts)
			if err != nil {
				return err
			}
			auditNote, auditLegacy := "", 0
			if auditDir != "" {
				if res.Manifest.Audit == nil {
					return fmt.Errorf("el paquete no trae ancla de auditoría que comparar")
				}
				e, err := engagement.Load(auditDir)
				if err != nil {
					return err
				}
				live, err := auditlog.CheckAnchor(filepath.Join(e.Dir, "audit.jsonl"), res.Manifest.Audit.Entries, res.Manifest.Audit.Head)
				if err != nil {
					return fmt.Errorf("el ancla del paquete no coincide con la auditoría viva: %w", err)
				}
				auditNote = fmt.Sprintf("Auditoría viva coherente con el ancla: %d entradas (%d posteriores al export).", live.Entries, live.Entries-res.Manifest.Audit.Entries)
				if auditLegacy = live.Legacy; auditLegacy > 0 {
					auditNote += fmt.Sprintf("\nAviso: %d líneas antiguas sin cadena; el ancla no detecta ediciones en todas ellas.", auditLegacy)
				}
			}
			if jsonOutput {
				return writeJSON(cmd, map[string]any{"verified": true, "signed": res.Signed, "trusted": res.Trusted, "key_id": res.KeyID, "audit_anchor_checked": auditNote != "", "audit_legacy_unchained": auditLegacy, "manifest": res.Manifest})
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Integridad interna comprobada para %d evidencias.\n", len(res.Manifest.Items))
			switch {
			case res.Trusted:
				fmt.Fprintf(out, "Firma válida de la clave esperada (%s).\n", res.KeyID)
			case res.Signed:
				fmt.Fprintf(out, "Firma válida, pero la clave %s NO se comparó con una conocida (use --pubkey): prueba consistencia, no autoría.\n", res.KeyID)
			default:
				fmt.Fprintln(out, "Sin firma: solo integridad interna; cualquiera puede regenerar este paquete.")
			}
			if res.Manifest.Audit != nil {
				fmt.Fprintf(out, "Ancla de auditoría: %d entradas, head %s\n", res.Manifest.Audit.Entries, res.Manifest.Audit.Head)
			}
			if auditNote != "" {
				fmt.Fprintln(out, auditNote)
			}
			return nil
		},
	}
	export.Flags().Bool("sign", false, "firma el paquete con ed25519 (clave de \"blackarch-cli keys init\")")
	export.Flags().String("key", "", "ruta de la clave privada (por defecto ~/.config/blackarch-cli/signing.key)")
	verify.Flags().String("pubkey", "", "clave pública esperada (PEM); exige que el paquete esté firmado con ella")
	verify.Flags().String("audit", "", "directorio del engagement: comprueba que su audit.jsonl vivo extiende el ancla del paquete (detecta truncado o reescritura posterior)")
	verify.Flags().Bool("require-signature", false, "falla si el paquete no está firmado")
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
