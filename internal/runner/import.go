package runner

import (
	"context"
	"errors"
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
	file, err := openArtifact(dir, relative)
	if err != nil {
		outcome.Error = err.Error()
		return outcome
	}
	defer file.Close()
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

func openArtifact(dir, relative string) (*os.File, error) {
	file, err := os.Open(filepath.Join(dir, relative))
	if err != nil {
		return nil, fmt.Errorf("abrir XML: %w", err)
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("no es un archivo regular")
	}
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("inspeccionar XML: %w", err)
	}
	return file, nil
}

// checkArtifact valida el XML sin archivarlo (--no-import).
func checkArtifact(dir, relative string) error {
	file, err := openArtifact(dir, relative)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = findings.ParseNmap(file)
	return err
}
