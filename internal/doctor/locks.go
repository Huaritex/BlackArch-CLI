package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/lockfile"
)

// checkLocks revisa los locks de un engagement. Solo informa: nunca los borra.
func checkLocks(cfg Config) Check {
	const name = "Bloqueos"
	var details []string
	status := StatusOK
	for _, relative := range []string{".run.lock", filepath.Join("evidence", ".import.lock")} {
		path := filepath.Join(cfg.EvidenceDir, relative)
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				status = StatusWarn
				details = append(details, path+": no se pudo inspeccionar")
			}
			continue
		}
		base := filepath.Base(path)
		if _, err := root.Lstat(base); err == nil {
			info, readErr := lockfile.Read(root, base)
			switch {
			case readErr != nil:
				status = StatusWarn
				details = append(details, path+": no determinable, dueño desconocido")
			case info.State() == lockfile.Orphan:
				status = StatusWarn
				details = append(details, path+": huérfano, "+info.String())
			case info.State() == lockfile.Alive:
				details = append(details, path+": en uso, "+info.String())
			default:
				status = StatusWarn
				details = append(details, path+": no determinable, "+info.String())
			}
		}
		_ = root.Close()
	}
	if len(details) == 0 {
		return newCheck(name, StatusOK, "sin bloqueos en "+cfg.EvidenceDir, "")
	}
	hint := ""
	if status != StatusOK {
		hint = "comprobar que no haya una ejecución o importación activa antes de quitar el lock a mano"
	}
	return newCheck(name, status, strings.Join(details, "; "), hint)
}
