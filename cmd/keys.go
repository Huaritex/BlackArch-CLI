package cmd

import (
	"fmt"

	"github.com/huaritex/blackarch-cli/internal/signing"
	"github.com/spf13/cobra"
)

func init() {
	parent := &cobra.Command{Use: "keys", Short: "Clave de firma ed25519 para paquetes de evidencia"}
	initCmd := &cobra.Command{Use: "init", Short: "Genera la clave de firma (no sobrescribe una existente)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("key")
		if path == "" {
			var err error
			if path, err = signing.DefaultKeyPath(); err != nil {
				return err
			}
		}
		pub, err := signing.GenerateKey(path)
		if err != nil {
			return err
		}
		if jsonOutput {
			return writeJSON(cmd, map[string]string{"key": path, "public_key": signing.PublicPath(path), "key_id": signing.KeyID(pub)})
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Clave privada: %s (0600; no la compartas ni la subas a ningún repositorio)\nClave pública: %s\nHuella (key_id): %s\n", path, signing.PublicPath(path), signing.KeyID(pub))
		fmt.Fprintln(cmd.OutOrStdout(), "Entrega la clave pública por un canal aparte a quien verificará tus paquetes (verify --pubkey).")
		return nil
	}}
	initCmd.Flags().String("key", "", "ruta de la clave privada (por defecto ~/.config/blackarch-cli/signing.key)")
	show := &cobra.Command{Use: "show", Short: "Muestra la huella y la ruta de la clave pública", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("key")
		if path == "" {
			var err error
			if path, err = signing.DefaultKeyPath(); err != nil {
				return err
			}
		}
		signer, err := signing.LoadSigner(path)
		if err != nil {
			return err
		}
		pub := signer.Public()
		if jsonOutput {
			return writeJSON(cmd, map[string]string{"key": path, "public_key": signing.PublicPath(path), "key_id": signing.KeyID(pub)})
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Clave pública: %s\nHuella (key_id): %s\n", signing.PublicPath(path), signing.KeyID(pub))
		return nil
	}}
	show.Flags().String("key", "", "ruta de la clave privada")
	parent.AddCommand(initCmd, show)
	rootCmd.AddCommand(parent)
}
