package cmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/runner"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
	"github.com/spf13/cobra"
)

type auditShowJSON struct {
	Report  auditlog.Report     `json:"report"`
	Entries []runner.AuditEntry `json:"entries"`
}

// auditDetail muestra el comando completo y, si lo hubo, el error del paso.
func auditDetail(entry runner.AuditEntry) string {
	oneLine := func(s string) string { return strings.Join(strings.Fields(textsafe.Sanitize(s)), " ") }
	detail := oneLine(strings.Join(entry.Command, " "))
	if entry.Error == "" {
		return detail
	}
	failure := "error: " + safeCell(entry.Error, 200)
	if detail == "" {
		return failure
	}
	return detail + " · " + failure
}

// newAuditShowCommand lista el registro como línea de tiempo (útil para
// reconstruir qué se ejecutó, cuándo y cómo se autorizó). Solo muestra un
// registro cuya cadena de hashes se verificó en la misma pasada.
func newAuditShowCommand() *cobra.Command {
	show := &cobra.Command{
		Use:   "show <directory>",
		Short: "Muestra la línea de tiempo verificada de audit.jsonl",
		Long: "Verifica la cadena de hashes y, solo si es íntegra, lista cada ejecución: hora, run, plantilla,\n" +
			"objetivo, estado, cómo se confirmó (interactive|yes_flag), el comando exacto y el error. Con --run\n" +
			"filtra por run_id; con --last N muestra las últimas N entradas.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := engagement.Load(args[0])
			if err != nil {
				return err
			}
			runID, _ := cmd.Flags().GetString("run")
			last, _ := cmd.Flags().GetInt("last")
			report, entries, err := runner.Timeline(filepath.Join(e.Dir, "audit.jsonl"), runID, last)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(cmd, auditShowJSON{Report: report, Entries: entries})
			}
			rows := make([][]string, 0, len(entries))
			for _, entry := range entries {
				when := "—"
				if entry.Time != nil && !entry.Time.IsZero() {
					when = entry.Time.UTC().Format(time.RFC3339)
				}
				rows = append(rows, []string{
					fmt.Sprint(entry.Seq), when, safeCell(entry.RunID, 24), safeCell(entry.Status, 16), safeCell(entry.Playbook, 20),
					safeCell(entry.Target, 40), safeCell(entry.Confirmation, 12), auditDetail(entry),
				})
			}
			out := cmd.OutOrStdout()
			switch {
			case len(rows) > 0:
				fmt.Fprintln(out, newTable([]string{"SEQ", "HORA (UTC)", "RUN", "ESTADO", "PLANTILLA", "OBJETIVO", "CONFIRMACIÓN", "COMANDO / ERROR"}, rows))
			case report.Entries == 0:
				fmt.Fprintln(out, "Aviso: el registro está vacío o no existe; no hay nada que mostrar ni verificar.")
			default:
				fmt.Fprintf(out, "Ninguna entrada coincide con --run %q.\n", safeCell(runID, 64))
			}
			_, err = fmt.Fprintf(out, "Cadena consistente: %d entradas (%d encadenadas, %d previas sin cadena). head: %s\n(El truncado de las últimas líneas solo se detecta con un ancla externa: audit verify --expect-head/--expect-entries o evidence verify --audit.)\n", report.Entries, report.Chained, report.Legacy, report.Head)
			return err
		},
	}
	show.Flags().String("run", "", "solo las entradas de este run_id")
	show.Flags().Int("last", 0, "solo las últimas N entradas (0 = todas)")
	return show
}
