package cmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/spf13/cobra"
)

// auditEntry es la vista de lectura de una línea de audit.jsonl. Los campos
// son los del evento del runner; las líneas de versiones anteriores pueden
// traer menos.
type auditEntry struct {
	Seq          int        `json:"seq"`
	Time         *time.Time `json:"time,omitempty"`
	RunID        string     `json:"run_id,omitempty"`
	Playbook     string     `json:"playbook,omitempty"`
	Target       string     `json:"target,omitempty"`
	Step         int        `json:"step,omitempty"`
	Status       string     `json:"status"`
	Command      []string   `json:"command,omitempty"`
	Artifact     string     `json:"artifact,omitempty"`
	Error        string     `json:"error,omitempty"`
	Confirmation string     `json:"confirmation,omitempty"`
}

type auditShowJSON struct {
	Report  auditlog.Report `json:"report"`
	Entries []auditEntry    `json:"entries"`
}

// newAuditShowCommand lista el registro como línea de tiempo (útil para
// reconstruir qué se ejecutó, cuándo y cómo se autorizó). Solo muestra un
// registro cuya cadena de hashes se verificó en la misma pasada.
func newAuditShowCommand() *cobra.Command {
	show := &cobra.Command{
		Use:   "show <directory>",
		Short: "Muestra la línea de tiempo verificada de audit.jsonl",
		Long: "Verifica la cadena de hashes y, solo si es íntegra, lista cada ejecución: hora, plantilla,\n" +
			"objetivo, estado, cómo se confirmó (interactive|yes_flag) y el comando exacto. Con --run\n" +
			"filtra por run_id; con --last N muestra las últimas N entradas.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := engagement.Load(args[0])
			if err != nil {
				return err
			}
			runID, _ := cmd.Flags().GetString("run")
			last, _ := cmd.Flags().GetInt("last")
			if last < 0 {
				return fmt.Errorf("--last no puede ser negativo")
			}
			report, lines, err := auditlog.Read(filepath.Join(e.Dir, "audit.jsonl"))
			if err != nil {
				return fmt.Errorf("auditoría NO íntegra, no se muestra: %w", err)
			}
			entries := make([]auditEntry, 0, len(lines))
			for i, raw := range lines {
				var entry auditEntry
				if err := json.Unmarshal(raw, &entry); err != nil {
					return fmt.Errorf("línea %d: %w", i+1, err)
				}
				if entry.Seq == 0 {
					entry.Seq = i + 1 // línea previa a la cadena
				}
				if runID != "" && entry.RunID != runID {
					continue
				}
				entries = append(entries, entry)
			}
			if last > 0 && len(entries) > last {
				entries = entries[len(entries)-last:]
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
				detail := strings.Join(entry.Command, " ")
				if detail == "" {
					detail = entry.Error
				}
				rows = append(rows, []string{
					fmt.Sprint(entry.Seq), when, safeCell(entry.Status, 16), safeCell(entry.Playbook, 20),
					safeCell(entry.Target, 40), safeCell(entry.Confirmation, 12), safeCell(detail, 80),
				})
			}
			out := cmd.OutOrStdout()
			if len(rows) > 0 {
				fmt.Fprintln(out, newTable([]string{"SEQ", "HORA (UTC)", "ESTADO", "PLANTILLA", "OBJETIVO", "CONFIRMACIÓN", "COMANDO / ERROR"}, rows))
			}
			if report.Entries == 0 {
				fmt.Fprintln(out, "Aviso: el registro está vacío o no existe; no hay nada que mostrar ni verificar.")
			}
			_, err = fmt.Fprintf(out, "Cadena consistente: %d entradas (%d encadenadas, %d previas sin cadena). head: %s\n(El truncado de las últimas líneas solo se detecta con un ancla externa: audit verify --expect-head/--expect-entries o evidence verify --audit.)\n", report.Entries, report.Chained, report.Legacy, report.Head)
			return err
		},
	}
	show.Flags().String("run", "", "solo las entradas de este run_id")
	show.Flags().Int("last", 0, "solo las últimas N entradas (0 = todas)")
	return show
}
