package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/spf13/cobra"
)

// writeJSON escribe value como JSON indentado. encoding/json deja pasar crudos
// los controles C1 (U+0080-U+009F) y los caracteres bidi/ancho cero, que una
// terminal interpreta o que disfrazan texto; aquí se escapan como \uXXXX
// (JSON válido que decodifica al mismo texto). ESC y C0 ya los escapa json.
func writeJSON(cmd *cobra.Command, value any) error {
	var buffer bytes.Buffer
	enc := json.NewEncoder(&buffer)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return err
	}
	var out strings.Builder
	for _, r := range buffer.String() {
		if (r >= 0x80 && r <= 0x9f) || textsafe.IsInvisible(r) {
			fmt.Fprintf(&out, `\u%04x`, r)
			continue
		}
		out.WriteRune(r)
	}
	_, err := io.WriteString(cmd.OutOrStdout(), out.String())
	return err
}

// WriteError keeps diagnostics on stderr and makes JSON failures machine readable.
func WriteError(out io.Writer, err error) {
	if jsonOutput {
		_ = json.NewEncoder(out).Encode(map[string]string{"error": err.Error()})
		return
	}
	_, _ = io.WriteString(out, "Error: "+err.Error()+"\n")
}
