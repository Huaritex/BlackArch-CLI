package cmd

import (
	"fmt"
	"os"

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
		fmt.Fprintf(cmd.OutOrStdout(), "Engagement creado: %s\nAlcance: %v\n", e.Dir, e.Scope.Targets)
		return nil
	}}
	create.Flags().String("scope", "", "archivo JSON con version, targets y exclude opcional (IP/CIDR)")
	create.Flags().Bool("allow-large-scope", false, "acepta explícitamente un alcance mayor a /16 IPv4 o /112 IPv6 (queda registrado)")
	create.Flags().String("authorization", "", "nota de autorización para este engagement")
	show := &cobra.Command{Use: "show <directory>", Short: "Muestra alcance y autorización", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		e, err := engagement.Load(args[0])
		if err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(cmd, e)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%s\nAlcance: %v\nExclusiones: %v\nAutorización: %s\n", e.Dir, e.Scope.Targets, e.Scope.Exclude, e.Authorization)
		return nil
	}}
	parent.AddCommand(create, show)
	parent.AddCommand(newEngagementEvidenceCommands()...)
	rootCmd.AddCommand(parent)
}
