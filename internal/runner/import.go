package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/huaritex/blackarch-cli/internal/findings"
)

// ImportOutcome records the automatic import of one artifact of a step that
// exited successfully. Error holds raw text; callers must sanitize it before printing.
type ImportOutcome struct {
	Artifact string `json:"artifact"`
	Imported bool   `json:"imported"`
	ScanID   string `json:"scan_id,omitempty"`
	Created  bool   `json:"created,omitempty"`
	Error    string `json:"error,omitempty"`
}

// importArtifact feeds a completed step's XML through the same validating
// importer used by `findings import`. Failures are returned as data so the run
// keeps its confirmed scan state; nothing is imported from failed steps.
func importArtifact(ctx context.Context, dir, relative string) ImportOutcome {
	outcome := ImportOutcome{Artifact: relative}
	file, err := os.Open(filepath.Join(dir, relative))
	if err != nil {
		outcome.Error = fmt.Errorf("abrir XML: %w", err).Error()
		return outcome
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		outcome.Error = fmt.Errorf("inspeccionar XML: %w", err).Error()
		return outcome
	}
	if !info.Mode().IsRegular() {
		outcome.Error = "XML no es un archivo regular"
		return outcome
	}
	imported, err := findings.ImportNmap(ctx, dir, file)
	if err != nil {
		outcome.Error = fmt.Errorf("importar XML: %w", err).Error()
		return outcome
	}
	outcome.Imported = true
	outcome.ScanID = imported.Evidence.SHA256[:12]
	outcome.Created = imported.Created
	return outcome
}
