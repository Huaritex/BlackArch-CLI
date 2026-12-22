// Package lockfile crea locks exclusivos que dicen quién los tiene, para poder
// distinguir uno huérfano de uno en uso.
package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

const maxBytes = 4096

// Info identifica al dueño de un lock.
type Info struct {
	PID       int       `json:"pid"`
	Host      string    `json:"host"`
	StartedAt time.Time `json:"started_at"`
}

// State dice si el dueño sigue vivo.
type State int

const (
	// Unknown: otro host o contenido ilegible; no se puede afirmar nada.
	Unknown State = iota
	Alive
	// Orphan: mismo host y el proceso ya no existe.
	Orphan
)

// Create toma el lock name dentro de root. Si ya existe devuelve un error que
// cumple os.IsExist.
func Create(root *os.Root, name string) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	host, hostErr := os.Hostname()
	data, jsonErr := json.Marshal(Info{PID: os.Getpid(), Host: host, StartedAt: time.Now().UTC()})
	_, writeErr := file.Write(data)
	if err := errors.Join(hostErr, jsonErr, writeErr, file.Close()); err != nil {
		_ = root.Remove(name)
		return fmt.Errorf("escribir %s: %w", name, err)
	}
	return nil
}

// Read lee el dueño de un lock. Rechaza symlinks, archivos especiales y
// contenido incompleto, como el de los locks de versiones anteriores.
func Read(root *os.Root, name string) (Info, error) {
	stat, err := root.Lstat(name)
	if err != nil {
		return Info{}, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > maxBytes {
		return Info{}, fmt.Errorf("%s no es un lock válido", name)
	}
	file, err := root.Open(name)
	if err != nil {
		return Info{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes))
	if err != nil {
		return Info{}, err
	}
	var info Info
	if err := json.Unmarshal(data, &info); err != nil {
		return Info{}, fmt.Errorf("%s sin datos de dueño: %w", name, err)
	}
	if info.PID <= 0 || info.Host == "" {
		return Info{}, fmt.Errorf("%s sin PID o host", name)
	}
	return info, nil
}

// State comprueba con la señal 0 si el proceso dueño existe.
func (i Info) State() State {
	host, err := os.Hostname()
	if err != nil || i.PID <= 0 || i.Host != host {
		return Unknown
	}
	switch err := syscall.Kill(i.PID, 0); {
	case err == nil, errors.Is(err, syscall.EPERM):
		return Alive
	case errors.Is(err, syscall.ESRCH):
		return Orphan
	}
	return Unknown
}

func (i Info) String() string {
	return fmt.Sprintf("PID %d en %s desde %s", i.PID, textsafe.Sanitize(i.Host), i.StartedAt.UTC().Format(time.RFC3339))
}

// Describe resume el dueño de un lock para mensajes de error.
func Describe(root *os.Root, name string) string {
	info, err := Read(root, name)
	if err != nil {
		return "dueño desconocido"
	}
	return info.String()
}
