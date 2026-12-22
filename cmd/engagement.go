package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/spf13/cobra"
)

func init() {
	parent := &cobra.Command{Use: "engagement", Short: "Gestiona alcance y autorización de un trabajo"}
	create := &cobra.Command{Use: "init <directory>", Short: "Crea un engagement privado desde un scope JSON", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		scopePath, _ := cmd.Flags().GetString("scope")
		authorization, _ := cmd.Flags().GetString("authorization")
		if scopePath == "" {
			return fmt.Errorf("--scope es obligatorio")
		}
		file, err := os.Open(scopePath)
		if err != nil {
			return err
		}
		scope, parseErr := engagement.ParseScope(file)
		closeErr := file.Close()
		if parseErr != nil {
			return parseErr
		}
		if closeErr != nil {
			return closeErr
		}
		scope.AllowLargeScope, _ = cmd.Flags().GetBool("allow-large-scope")
		scope.AllowSpecialRanges, _ = cmd.Flags().GetBool("allow-special-ranges")
		e, err := engagement.Create(args[0], scope, authorization)
		if err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(cmd, e)
		}
		if e.Scope.AllowLargeScope {
			fmt.Fprintln(cmd.ErrOrStderr(), "AVISO: alcance amplio aceptado explícitamente; quedó registrado en scope.json y AUTHORIZATION.md.")
		}
		if e.Scope.AllowSpecialRanges {
			fmt.Fprintln(cmd.ErrOrStderr(), "AVISO: rangos especiales aceptados explícitamente; quedó registrado en scope.json y AUTHORIZATION.md.")
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Engagement creado: %s\nAlcance: %v\n", e.Dir, e.Scope.Targets)
		return nil
	}}
	create.Flags().String("scope", "", "archivo JSON con version, targets y exclude opcional (IP/CIDR)")
	create.Flags().Bool("allow-large-scope", false, "acepta explícitamente un alcance mayor a /16 IPv4 o /112 IPv6 (queda registrado)")
	create.Flags().Bool("allow-special-ranges", false, "acepta explícitamente multicast, broadcast, link-local o 0.0.0.0/8 (queda registrado)")
	create.Flags().String("authorization", "", "nota de autorización para este engagement")
	show := &cobra.Command{Use: "show <directory>", Short: "Muestra alcance y autorización", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := engagement.Load(args[0])
		if err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(cmd, e)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s\nAlcance: %v\nExclusiones: %v\n", e.Dir, e.Scope.Targets, e.Scope.Exclude)
		if e.Scope.NotBefore != nil || e.Scope.NotAfter != nil {
			window := "vigente"
			if err := e.Scope.CheckWindow(time.Now()); err != nil {
				window = err.Error()
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Ventana: %s → %s (%s)\n", formatBound(e.Scope.NotBefore), formatBound(e.Scope.NotAfter), window)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Autorización: %s\n", e.Authorization)
		return nil
	}}
	verify := &cobra.Command{Use: "verify <directory>", Short: "Verifica la cadena de hashes de audit.jsonl", Long: "Comprueba que audit.jsonl no fue editado, reordenado ni tuvo líneas borradas o insertadas. El truncado de las últimas líneas solo se detecta anclando la huella (head) y el número de entradas fuera del equipo y pasándolas con --expect-head y --expect-entries. Las líneas de versiones anteriores sin cadena se cuentan como no verificables.", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := engagement.Load(args[0])
		if err != nil {
			return err
		}
		head, _ := cmd.Flags().GetString("expect-head")
		entries, _ := cmd.Flags().GetInt("expect-entries")
		// Un ancla pedida pero vacía (variable sin definir) no puede omitirse en silencio.
		if cmd.Flags().Changed("expect-head") && head == "" {
			return fmt.Errorf("--expect-head no puede estar vacío")
		}
		if cmd.Flags().Changed("expect-entries") && entries <= 0 {
			return fmt.Errorf("--expect-entries debe ser mayor que 0")
		}
		report, err := auditlog.Verify(filepath.Join(e.Dir, "audit.jsonl"), auditlog.Options{ExpectHead: head, ExpectEntries: entries})
		if err != nil {
			return fmt.Errorf("auditoría NO íntegra: %w", err)
		}
		if jsonOutput {
			return writeJSON(cmd, report)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Auditoría íntegra: %d entradas (%d encadenadas, %d previas sin cadena)\nhead: %s\n", report.Entries, report.Chained, report.Legacy, report.Head)
		return nil
	}}
	verify.Flags().String("expect-head", "", "huella head anotada antes (detecta truncado)")
	verify.Flags().Int("expect-entries", 0, "número de entradas anotado antes (detecta truncado)")
	auditCmd := &cobra.Command{Use: "audit", Short: "Integridad del registro de auditoría"}
	auditCmd.AddCommand(verify, newAuditShowCommand())
	parent.AddCommand(create, show, auditCmd)
	parent.AddCommand(newEngagementEvidenceCommands()...)
	rootCmd.AddCommand(parent)
}

func formatBound(t *time.Time) string {
	if t == nil {
		return "sin límite"
	}
	return t.Format(time.RFC3339)
}
