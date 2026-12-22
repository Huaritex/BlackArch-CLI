package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

const ignoreAuditUsage = "presenta los resultados aunque la cadena de audit.jsonl esté rota, marcándolo en la salida"

// requireIntactAudit verifica audit.jsonl antes de presentar resultados de un
// engagement. Con --ignore-audit devuelve el aviso que la salida debe llevar.
// No detecta el truncado de las últimas líneas ni un registro borrado entero.
func requireIntactAudit(cmd *cobra.Command, dir string) (warning string, err error) {
	report, err := auditlog.Verify(filepath.Join(dir, "audit.jsonl"), auditlog.Options{})
	if err != nil {
		if ignore, _ := cmd.Flags().GetBool("ignore-audit"); !ignore {
			return "", fmt.Errorf("auditoría NO íntegra (use --ignore-audit para continuar de todos modos): %w", err)
		}
		warning = "La cadena de audit.jsonl NO es íntegra: " + textsafe.Sanitize(err.Error()) + ". Resultados presentados por --ignore-audit."
		fmt.Fprintln(cmd.ErrOrStderr(), "Aviso:", warning)
		return warning, nil
	}
	if report.Legacy > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Aviso: %d líneas antiguas de audit.jsonl sin cadena; no se pueden verificar.\n", report.Legacy)
	}
	return "", nil
}
