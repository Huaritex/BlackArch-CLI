package install

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
)

// Valores de AuditRecord.Confirmation; los mismos que usa el runner.
const (
	ConfirmInteractive = "interactive"
	ConfirmYesFlag     = "yes_flag"
)

// AuditRecord es una línea de install-audit.jsonl. Las instalaciones no
// pertenecen a un engagement, así que tienen su propio registro encadenado.
type AuditRecord struct {
	Time         time.Time `json:"time"`
	ID           string    `json:"install_id"`
	Source       string    `json:"source"` // cli | tui
	Packages     []string  `json:"packages"`
	Confirmation string    `json:"confirmation"`
	Status       string    `json:"status"` // started | completed | failed
	Error        string    `json:"error,omitempty"`
}

// AuditPath devuelve la ruta del registro de instalaciones.
func AuditPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("obtener directorio de configuración: %w", err)
	}
	return filepath.Join(base, "blackarch-cli", "install-audit.jsonl"), nil
}

// BeginAudit registra el inicio de una instalación y devuelve la función que
// registra su resultado. Si no se puede registrar, el llamador no debe instalar.
func BeginAudit(names []string, confirmation, source string) (finish func(error) error, err error) {
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	record := AuditRecord{ID: hex.EncodeToString(id), Source: source, Packages: append([]string(nil), names...), Confirmation: confirmation, Status: "started"}
	path, err := AuditPath()
	if err != nil {
		return nil, err
	}
	if err := appendAudit(path, record); err != nil {
		return nil, fmt.Errorf("registrar la instalación en %s: %w", path, err)
	}
	return func(cause error) error {
		record.Status = "completed"
		if cause != nil {
			record.Status, record.Error = "failed", cause.Error()
		}
		if err := appendAudit(path, record); err != nil {
			return fmt.Errorf("registrar el resultado en %s: %w", path, err)
		}
		return nil
	}, nil
}

// appendAudit abre, añade y cierra bajo flock: dos instalaciones simultáneas no
// pueden bifurcar la cadena, y el kernel libera el bloqueo si el proceso muere.
func appendAudit(path string, record AuditRecord) (retErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("el directorio de configuración no es un directorio real")
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".install-audit.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, lock.Close()) }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	log, err := auditlog.Open(path)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, log.Close()) }()
	record.Time = time.Now().UTC()
	return log.Append(record)
}
