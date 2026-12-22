package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
)

// AuditEntry es una línea de audit.jsonl leída para consulta. Time es puntero
// porque las líneas de versiones anteriores pueden no traer hora.
type AuditEntry struct {
	Seq  int        `json:"seq"`
	Time *time.Time `json:"time,omitempty"`
	Event
}

// Timeline verifica audit.jsonl y devuelve sus entradas en la misma pasada.
// runID, si no está vacío, filtra por ejecución; last > 0 deja las últimas N.
func Timeline(path, runID string, last int) (auditlog.Report, []AuditEntry, error) {
	if last < 0 {
		return auditlog.Report{}, nil, errors.New("--last no puede ser negativo")
	}
	report, lines, err := auditlog.Read(path)
	if errors.Is(err, auditlog.ErrTooLarge) {
		return report, nil, err
	}
	if err != nil {
		return report, nil, fmt.Errorf("auditoría NO íntegra o ilegible, no se muestra: %w", err)
	}
	entries := make([]AuditEntry, 0, len(lines))
	for i, raw := range lines {
		var entry AuditEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return report, nil, fmt.Errorf("línea %d de la auditoría con un formato no reconocido: %w", i+1, err)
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
	return report, entries, nil
}
