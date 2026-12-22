// Package workhistory stores immutable summaries of explicitly archived local workflows.
package workhistory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/pcapsummary"
)

const directory = "workflow-history"
const maxRecordBytes = 32 * 1024

type Record struct {
	Schema       int                 `json:"schema"`
	Workflow     string              `json:"workflow"`
	CLIVersion   string              `json:"cli_version"`
	SourceName   string              `json:"source_name"`
	SourceSHA256 string              `json:"source_sha256"`
	Summary      pcapsummary.Summary `json:"summary"`
}

type Entry struct {
	ID       string    `json:"id"`
	StoredAt time.Time `json:"stored_at"`
	Record
}

func open(dir string, create bool) (*os.Root, error) {
	e, err := engagement.Load(dir)
	if err != nil {
		return nil, err
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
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
		return nil, fmt.Errorf("el directorio de historial cambió durante la apertura")
	}
	return root, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validID(id string) bool {
	if len(id) != 64 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func Save(ctx context.Context, dir string, record Record) (_ Entry, retErr error) {
	record.Schema, record.Workflow = 1, "pcap-summary"
	data, err := json.Marshal(record)
	if err != nil {
		return Entry{}, err
	}
	if len(data) > maxRecordBytes || !validID(record.SourceSHA256) {
		return Entry{}, errors.New("registro de historial inválido")
	}
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	root, err := open(dir, true)
	if err != nil {
		return Entry{}, err
	}
	defer root.Close()
	id := digest(data)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Entry{}, err
	}
	temp := ".record-" + hex.EncodeToString(nonce[:])
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Entry{}, err
	}
	defer func() {
		if err := root.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("limpiar registro temporal: %w", err))
		}
	}()
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return Entry{}, err
	}
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	if err := root.Link(temp, id+".json"); err != nil {
		if errors.Is(err, os.ErrExist) {
			return read(root, id)
		}
		return Entry{}, err
	}
	return read(root, id)
}

func read(root *os.Root, id string) (Entry, error) {
	if !validID(id) {
		return Entry{}, fmt.Errorf("ID inválido: %q", id)
	}
	name := id + ".json"
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Entry{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Entry{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > maxRecordBytes {
		return Entry{}, fmt.Errorf("registro %s inválido", id)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxRecordBytes+1))
	if err != nil {
		return Entry{}, err
	}
	if len(data) > maxRecordBytes || digest(data) != id {
		return Entry{}, fmt.Errorf("no coincide la huella del registro %s", id)
	}
	var record Record
	if err := json.Unmarshal(data, &record); err != nil {
		return Entry{}, err
	}
	if record.Schema != 1 || record.Workflow != "pcap-summary" || !validID(record.SourceSHA256) {
		return Entry{}, fmt.Errorf("registro %s con formato desconocido", id)
	}
	return Entry{ID: id, StoredAt: info.ModTime().UTC(), Record: record}, nil
}

func Get(dir, id string) (Entry, error) {
	if !validID(id) {
		return Entry{}, fmt.Errorf("ID inválido: %q", id)
	}
	root, err := open(dir, false)
	if err != nil {
		return Entry{}, err
	}
	defer root.Close()
	return read(root, id)
}

// Resolve acepta un ID completo o un prefijo único de al menos minPrefix
// caracteres hexadecimales.
func Resolve(ctx context.Context, dir, selector string) (Entry, error) {
	if validID(selector) {
		return Get(dir, selector)
	}
	entries, err := List(ctx, dir)
	if err != nil {
		return Entry{}, err
	}
	ids := make([]string, len(entries))
	for i, entry := range entries {
		ids[i] = entry.ID
	}
	id, err := matchPrefix(ids, selector)
	if err != nil {
		return Entry{}, err
	}
	return Get(dir, id)
}

const minPrefix = 8

func matchPrefix(ids []string, selector string) (string, error) {
	if len(selector) < minPrefix || strings.Trim(selector, "0123456789abcdef") != "" {
		return "", fmt.Errorf("ID inválido %q: usar al menos %d caracteres hexadecimales", selector, minPrefix)
	}
	found := ""
	for _, id := range ids {
		if strings.HasPrefix(id, selector) {
			if found != "" {
				return "", fmt.Errorf("prefijo %q ambiguo", selector)
			}
			found = id
		}
	}
	if found == "" {
		return "", fmt.Errorf("ningún resumen coincide con %q", selector)
	}
	return found, nil
}

func List(ctx context.Context, dir string) ([]Entry, error) {
	entries := []Entry{}
	root, err := open(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		// Only treat a missing archive as empty if the engagement exists.
		if _, err := engagement.Load(dir); err != nil {
			return nil, err
		}
		return entries, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names, err := file.Readdirnames(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		for _, name := range names {
			id, ok := strings.CutSuffix(name, ".json")
			if !ok || !validID(id) {
				continue
			}
			entry, err := read(root, id)
			if err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].StoredAt.Equal(entries[j].StoredAt) {
			return entries[i].ID < entries[j].ID
		}
		return entries[i].StoredAt.Before(entries[j].StoredAt)
	})
	return entries, nil
}
