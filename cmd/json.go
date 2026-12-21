package cmd

import (
	"encoding/json"
	"github.com/spf13/cobra"
	"io"
)

func writeJSON(cmd *cobra.Command, value any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

// WriteError keeps diagnostics on stderr and makes JSON failures machine readable.
func WriteError(out io.Writer, err error) {
	if jsonOutput {
		_ = json.NewEncoder(out).Encode(map[string]string{"error": err.Error()})
		return
	}
	_, _ = io.WriteString(out, "Error: "+err.Error()+"\n")
}
