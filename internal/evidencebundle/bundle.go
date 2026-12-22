package evidencebundle

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/signing"
	"github.com/huaritex/blackarch-cli/internal/workhistory"
)

const maxEntry = 32 << 20
const maxTotal = 128 << 20
const maxEntries = 2048
const manifestName = "manifest.json"
const signatureName = "manifest.sig"

type Item struct {
	Kind             string       `json:"kind"`
	Path             string       `json:"path"`
	SHA256           string       `json:"sha256"`
	Bytes            int64        `json:"bytes"`
	SourceSHA256     string       `json:"source_sha256"`
	OriginalIncluded bool         `json:"original_included"`
	CaptureTime      *time.Time   `json:"scan_time,omitempty"`
	StoredAt         *time.Time   `json:"stored_at,omitempty"`
	Declaration      *Declaration `json:"provenance,omitempty"`
}

type Manifest struct {
	Schema int              `json:"schema"`
	Scope  engagement.Scope `json:"scope"`
	Items  []Item           `json:"items"`
	// Audit ancla el estado de audit.jsonl al exportar (entradas y huella de
	// cabeza). Con el paquete firmado, permite detectar después un truncado.
	Audit *AuditAnchor `json:"audit,omitempty"`
}

// AuditAnchor es la huella de la auditoría encadenada en el momento de exportar.
type AuditAnchor struct {
	Entries int    `json:"entries"`
	Head    string `json:"head"`
}

// Export genera el paquete sin firma (integridad interna solamente).
func Export(ctx context.Context, dir, path string) (Manifest, error) {
	return ExportSigned(ctx, dir, path, nil)
}

// ExportSigned genera el paquete y, si signer no es nil, añade manifest.sig
// con una firma ed25519 sobre los bytes exactos de manifest.json.
func ExportSigned(ctx context.Context, dir, path string, signer *signing.Signer) (Manifest, error) {
	e, err := engagement.Load(dir)
	if err != nil {
		return Manifest{}, err
	}
	scans, err := findings.ListScans(ctx, dir)
	if err != nil {
		return Manifest{}, err
	}
	summaries, err := workhistory.List(ctx, dir)
	if err != nil {
		return Manifest{}, err
	}
	if len(scans)+len(summaries) > maxEntries {
		return Manifest{}, errors.New("demasiadas evidencias para un paquete")
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return Manifest{}, err
	}
	defer base.Close()

	notes, err := openPrivateRoot(base, declarationsDir, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	if notes != nil {
		defer notes.Close()
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".blackarch-export-*")
	if err != nil {
		return Manifest{}, err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	manifest := Manifest{Schema: 1, Scope: e.Scope, Items: []Item{}}
	report, err := auditlog.Verify(filepath.Join(e.Dir, "audit.jsonl"), auditlog.Options{})
	if err != nil {
		return Manifest{}, fmt.Errorf("la auditoría no es íntegra, no se exporta: %w", err)
	}
	if report.Entries > 0 {
		manifest.Audit = &AuditAnchor{Entries: report.Entries, Head: report.Head}
	}
	writer := zip.NewWriter(file)
	var total int64
	copyItem := func(root *os.Root, kind, name, id, sourceHash string, scanAt, storedAt *time.Time) error {
		declaration, err := readDeclaration(notes, kind, id)
		if err != nil {
			return err
		}
		input, size, err := openRegular(root, name, maxEntry)
		if err != nil {
			return err
		}
		defer input.Close()
		if total+size > maxTotal {
			return errors.New("el paquete excede el límite de evidencias")
		}
		item := Item{Kind: kind, Path: artifactPath(kind, id), SHA256: id, Bytes: size,
			SourceSHA256: sourceHash, OriginalIncluded: kind == "nmap", CaptureTime: scanAt,
			StoredAt: storedAt, Declaration: declaration}
		dest, err := writer.Create(item.Path)
		if err != nil {
			return err
		}
		if err := copyChecked(ctx, dest, input, item); err != nil {
			return err
		}
		total += size
		manifest.Items = append(manifest.Items, item)
		return nil
	}

	if len(scans) > 0 {
		root, err := openPrivateRoot(base, "evidence", false)
		if err != nil {
			return Manifest{}, err
		}
		defer root.Close()
		for _, scan := range scans {
			for _, host := range scan.Evidence.Hosts {
				if err := e.Scope.Allows(host); err != nil {
					return Manifest{}, fmt.Errorf("evidencia fuera del alcance exportado: %w", err)
				}
			}
			id := scan.Evidence.SHA256
			if err := copyItem(root, "nmap", id+".xml", id, id, scan.Record.ScanTime, scan.Record.ImportedAt); err != nil {
				return Manifest{}, err
			}
		}
	}
	if len(summaries) > 0 {
		root, err := openPrivateRoot(base, "workflow-history", false)
		if err != nil {
			return Manifest{}, err
		}
		defer root.Close()
		for _, summary := range summaries {
			if err := copyItem(root, "pcap", summary.ID+".json", summary.ID, summary.SourceSHA256, nil, &summary.StoredAt); err != nil {
				return Manifest{}, err
			}
		}
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if len(data) > maxEntry {
		return Manifest{}, errors.New("el manifiesto excede el límite permitido")
	}
	entry, err := writer.Create(manifestName)
	if err != nil {
		return Manifest{}, err
	}
	if _, err := entry.Write(data); err != nil {
		return Manifest{}, err
	}
	if signer != nil {
		sigData, err := json.MarshalIndent(signer.Sign(data), "", "  ")
		if err != nil {
			return Manifest{}, err
		}
		sigEntry, err := writer.Create(signatureName)
		if err != nil {
			return Manifest{}, err
		}
		if _, err := sigEntry.Write(sigData); err != nil {
			return Manifest{}, err
		}
	}
	if err := errors.Join(writer.Close(), file.Sync(), file.Close()); err != nil {
		return Manifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if err := os.Link(file.Name(), path); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func artifactPath(kind, id string) string {
	if kind == "nmap" {
		return "evidence/" + id + ".xml"
	}
	return "workflow-history/" + id + ".json"
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func copyChecked(ctx context.Context, dest io.Writer, source io.Reader, item Item) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dest, h), io.LimitReader(contextReader{ctx, source}, item.Bytes+1))
	if err != nil {
		return err
	}
	if n != item.Bytes || hex.EncodeToString(h.Sum(nil)) != item.SHA256 {
		return fmt.Errorf("la huella o longitud no coincide: %q", item.Path)
	}
	return nil
}

// Result describe qué se comprobó de un paquete.
type Result struct {
	Manifest Manifest `json:"manifest"`
	// Signed: el paquete trae firma y esta es válida para su manifiesto.
	Signed bool `json:"signed"`
	// KeyID es la huella de la clave que firmó (vacío si no hay firma).
	KeyID string `json:"key_id,omitempty"`
	// Trusted: la clave que firmó es la clave pública esperada. Sin
	// TrustedKey, una firma válida solo prueba consistencia, no autoría.
	Trusted bool `json:"trusted"`
}

// Options controla la verificación de la firma.
type Options struct {
	// TrustedKey, si no es nil, exige que el paquete esté firmado con ella.
	TrustedKey ed25519.PublicKey
	// RequireSignature falla si el paquete no está firmado.
	RequireSignature bool
}

// Verify comprueba solo la integridad interna (y la firma, si existe y es
// inválida, falla). No confía en ninguna clave.
func Verify(ctx context.Context, path string) (Manifest, error) {
	res, err := VerifyWith(ctx, path, Options{})
	return res.Manifest, err
}

func VerifyWith(ctx context.Context, path string, opts Options) (Result, error) {
	manifest, signed, keyID, err := verifyZip(ctx, path, opts)
	if err != nil {
		return Result{}, err
	}
	res := Result{Manifest: manifest, Signed: signed, KeyID: keyID}
	res.Trusted = signed && opts.TrustedKey != nil && keyID == signing.KeyID(opts.TrustedKey)
	return res, nil
}

func verifyZip(ctx context.Context, path string, opts Options) (Manifest, bool, string, error) {
	manifest, raw, data, err := verifyContents(ctx, path)
	if err != nil {
		return Manifest{}, false, "", err
	}
	if data == nil {
		if opts.RequireSignature || opts.TrustedKey != nil {
			return Manifest{}, false, "", errors.New("el paquete no está firmado")
		}
		return manifest, false, "", nil
	}
	var sig signing.Signature
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return Manifest{}, false, "", fmt.Errorf("firma inválida: %w", err)
	}
	pub, err := sig.Verify(raw)
	if err != nil {
		return Manifest{}, false, "", err
	}
	keyID := signing.KeyID(pub)
	if opts.TrustedKey != nil && keyID != signing.KeyID(opts.TrustedKey) {
		return Manifest{}, false, "", fmt.Errorf("firmado por la clave %s, distinta de la esperada %s", keyID, signing.KeyID(opts.TrustedKey))
	}
	return manifest, true, keyID, nil
}

// verifyContents valida el ZIP y su manifiesto; devuelve además el lector de
// la firma (si existe) y los bytes exactos del manifiesto.
func verifyContents(ctx context.Context, path string) (Manifest, []byte, []byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Manifest{}, nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Manifest{}, nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxTotal+maxEntry+(4<<20) {
		return Manifest{}, nil, nil, errors.New("se requiere un ZIP regular dentro del límite de tamaño")
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return Manifest{}, nil, nil, err
	}
	if len(z.File) > maxEntries+1 {
		return Manifest{}, nil, nil, errors.New("demasiadas entradas ZIP")
	}
	files := make(map[string]*zip.File, len(z.File))
	for _, item := range z.File {
		if _, exists := files[item.Name]; exists || !item.Mode().IsRegular() {
			return Manifest{}, nil, nil, errors.New("el ZIP contiene entradas duplicadas o especiales")
		}
		files[item.Name] = item
	}
	m := files[manifestName]
	if m == nil || m.UncompressedSize64 > maxEntry {
		return Manifest{}, nil, nil, errors.New("manifiesto ausente o demasiado grande")
	}
	r, err := m.Open()
	if err != nil {
		return Manifest{}, nil, nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(contextReader{ctx, r}, maxEntry+1))
	if err := errors.Join(readErr, r.Close()); err != nil {
		return Manifest{}, nil, nil, err
	}
	var manifest Manifest
	if len(raw) > maxEntry || json.Unmarshal(raw, &manifest) != nil {
		return Manifest{}, nil, nil, errors.New("manifiesto inválido")
	}
	sigEntry := files[signatureName]
	expected := len(manifest.Items) + 1
	if sigEntry != nil {
		expected++
	}
	if manifest.Schema != 1 || manifest.Items == nil || expected != len(files) {
		return Manifest{}, nil, nil, errors.New("manifiesto inválido")
	}
	if err := manifest.Scope.Validate(); err != nil {
		return Manifest{}, nil, nil, err
	}
	var total int64
	for _, item := range manifest.Items {
		if (item.Kind != "nmap" && item.Kind != "pcap") || !validHash(item.SHA256) || !validHash(item.SourceSHA256) ||
			item.Path != artifactPath(item.Kind, item.SHA256) || item.Bytes < 0 || item.Bytes > maxEntry ||
			item.OriginalIncluded != (item.Kind == "nmap") || (item.Kind == "nmap" && item.SourceSHA256 != item.SHA256) {
			return Manifest{}, nil, nil, errors.New("referencia inválida en el manifiesto")
		}
		entry := files[item.Path]
		if entry == nil || entry.UncompressedSize64 != uint64(item.Bytes) || total+item.Bytes > maxTotal {
			return Manifest{}, nil, nil, fmt.Errorf("archivo ausente o longitud inválida: %q", item.Path)
		}
		source, err := entry.Open()
		if err != nil {
			return Manifest{}, nil, nil, err
		}
		var record bytes.Buffer
		dest := io.Discard
		if item.Kind == "pcap" {
			if item.Bytes > maxDeclaration*2 {
				_ = source.Close()
				return Manifest{}, nil, nil, errors.New("resumen PCAP demasiado grande")
			}
			dest = &record
		}
		err = copyChecked(ctx, dest, source, item)
		if err := errors.Join(err, source.Close()); err != nil {
			return Manifest{}, nil, nil, err
		}
		if item.Kind == "pcap" {
			var summary workhistory.Record
			if json.Unmarshal(record.Bytes(), &summary) != nil || summary.Schema != 1 ||
				summary.Workflow != "pcap-summary" || summary.SourceSHA256 != item.SourceSHA256 {
				return Manifest{}, nil, nil, errors.New("la referencia PCAP del manifiesto no coincide con el resumen")
			}
		}
		total += item.Bytes
		delete(files, item.Path)
	}
	var sigData []byte
	if sigEntry != nil {
		if sigEntry.UncompressedSize64 > 64<<10 {
			return Manifest{}, nil, nil, errors.New("firma demasiado grande")
		}
		sr, err := sigEntry.Open()
		if err != nil {
			return Manifest{}, nil, nil, err
		}
		sigData, readErr = io.ReadAll(io.LimitReader(contextReader{ctx, sr}, 64<<10+1))
		if err := errors.Join(readErr, sr.Close()); err != nil || len(sigData) > 64<<10 {
			return Manifest{}, nil, nil, errors.New("firma ilegible")
		}
	}
	return manifest, raw, sigData, nil
}
