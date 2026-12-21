// Package evidencebundle records operator declarations and exports verified evidence.
package evidencebundle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

const maxDeclaration = 16 * 1024
const declarationsDir = "provenance"

type Declaration struct {
	Origin     string     `json:"declared_origin"`
	Note       string     `json:"note,omitempty"`
	CapturedAt *time.Time `json:"declared_captured_at,omitempty"`
	RecordedAt time.Time  `json:"recorded_at"`
}

func validHash(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func openPrivateRoot(base *os.Root, directory string, create bool) (*os.Root, error) {
	if create {
		if err := base.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := base.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, fmt.Errorf("%s debe ser un directorio privado (0700)", directory)
	}
	root, err := base.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0700 {
		root.Close()
		return nil, fmt.Errorf("el directorio %s cambió durante la apertura", directory)
	}
	return root, nil
}

// openRegular anchors private evidence reads to an already verified directory.
func openRegular(root *os.Root, name string, maxSize int64) (*os.File, int64, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxSize {
		f.Close()
		return nil, 0, fmt.Errorf("archivo de evidencia privado inválido: %q", name)
	}
	return f, info.Size(), nil
}

func AddDeclaration(ctx context.Context, dir, kind, id string, item Declaration) error {
	if !validHash(id) {
		return errors.New("se requiere un SHA256 completo o un ID completo del historial PCAP")
	}
	item.Origin = strings.TrimSpace(item.Origin)
	if item.Origin == "" {
		return errors.New("indicá un origen declarado")
	}
	item.RecordedAt = time.Now().UTC()
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if len(data) > maxDeclaration {
		return errors.New("la procedencia excede 16 KiB")
	}
	switch kind {
	case "nmap":
		scans, err := findings.ListScanReferences(ctx, dir)
		if err != nil {
			return err
		}
		found := false
		for _, scan := range scans {
			found = found || scan.SHA256 == id
		}
		if !found {
			return fmt.Errorf("el XML %s no está archivado", id)
		}
	case "pcap":
		if _, err := workhistory.Get(dir, id); err != nil {
			return err
		}
	default:
		return errors.New("el tipo debe ser nmap o pcap")
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return err
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return err
	}
	defer base.Close()
	root, err := openPrivateRoot(base, declarationsDir, true)
	if err != nil {
		return err
	}
	defer root.Close()

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := ".note-" + hex.EncodeToString(nonce[:])
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(temp) }()
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return root.Link(temp, kind+"-"+id+".json")
}

func readDeclaration(root *os.Root, kind, id string) (*Declaration, error) {
	if root == nil {
		return nil, nil
	}
	f, _, err := openRegular(root, kind+"-"+id+".json", maxDeclaration)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDeclaration+1))
	if err != nil {
		return nil, err
	}
	var item Declaration
	if len(data) > maxDeclaration || json.Unmarshal(data, &item) != nil || strings.TrimSpace(item.Origin) == "" || item.RecordedAt.IsZero() {
		return nil, errors.New("declaración de procedencia inválida")
	}
	return &item, nil
}

func GetDeclaration(dir, kind, id string) (*Declaration, error) {
	if !validHash(id) || (kind != "nmap" && kind != "pcap") {
		return nil, errors.New("tipo o referencia de evidencia inválidos")
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return nil, err
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	root, err := openPrivateRoot(base, declarationsDir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readDeclaration(root, kind, id)
}
