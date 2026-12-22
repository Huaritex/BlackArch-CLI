package findings

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/lockfile"
)

const (
	MaxObservationRecords = 100000
	MaxEvidenceFiles      = 128
	MaxArchiveBytes       = 64 << 20
	maxArchiveEntries     = MaxEvidenceFiles + 16
)

// Evidence identifies exact source bytes. The digest detects modification; it
// does not establish who produced a scan or prove the scan is authentic.
type Evidence struct {
	SHA256       string   `json:"sha256"`
	File         string   `json:"file"`
	Hosts        []string `json:"hosts"`
	Observations int      `json:"observations"`
}
type ServiceObservation struct {
	Name     string   `json:"name"`
	Product  string   `json:"product"`
	Version  string   `json:"version"`
	Evidence []string `json:"evidence"`
	// Guessed: en toda la evidencia, nmap solo lo dedujo del número de puerto.
	Guessed bool `json:"guessed,omitempty"`
}
type Finding struct {
	Host     string               `json:"host"`
	Protocol string               `json:"protocol"`
	Port     int                  `json:"port"`
	Services []ServiceObservation `json:"services"`
	Evidence []string             `json:"evidence"`
}
type ImportResult struct {
	Evidence Evidence `json:"evidence"`
	Created  bool     `json:"created"`
}
type Collection struct {
	Evidence []Evidence `json:"evidence"`
	Findings []Finding  `json:"findings"`
}

func emptyCollection() Collection { return Collection{Evidence: []Evidence{}, Findings: []Finding{}} }

// readArchiveBytes bounds bytes and no-progress reads, checking cancellation
// between reads. As with io.Reader generally, a blocked Read requires the caller
// to cancel/close its own source; this function does not take ownership of it.
func readArchiveBytes(ctx context.Context, reader io.Reader) ([]byte, error) {
	return readBounded(ctx, reader, MaxXMLBytes)
}

func readBounded(ctx context.Context, reader io.Reader, limit int) ([]byte, error) {
	var buffer bytes.Buffer
	chunk := make([]byte, 32<<10)
	idle := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := limit + 1 - buffer.Len()
		if remaining < len(chunk) {
			chunk = chunk[:remaining]
		}
		n, err := reader.Read(chunk)
		if n > 0 {
			idle = 0
			_, _ = buffer.Write(chunk[:n])
			if buffer.Len() > limit {
				return nil, fmt.Errorf("archivo excede %d bytes", limit)
			}
		} else {
			idle++
			if idle >= 100 {
				return nil, io.ErrNoProgress
			}
		}
		if err == io.EOF {
			return buffer.Bytes(), ctx.Err()
		}
		if err != nil {
			return nil, err
		}
	}
}

func validateScanScope(ctx context.Context, scan Scan, scope engagement.Scope) error {
	seen := map[string]bool{}
	for _, host := range scan.Hosts {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, ip := range host.IPs() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if seen[ip] {
				continue
			}
			seen[ip] = true
			if err := scope.Allows(ip); err != nil {
				return fmt.Errorf("evidencia fuera del alcance: %w", err)
			}
		}
	}
	return nil
}
func validateCollectionScope(ctx context.Context, collection Collection, scope engagement.Scope) error {
	for _, source := range collection.Evidence {
		for _, ip := range source.Hosts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := scope.Allows(ip); err != nil {
				return fmt.Errorf("evidencia %s fuera del alcance actual: %w", source.SHA256, err)
			}
		}
	}
	return ctx.Err()
}

func openEvidenceDir(e *engagement.Engagement, create bool) (*os.Root, error) {
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	if create {
		if err := base.Mkdir("evidence", 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	info, err := base.Lstat("evidence")
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("evidence debe ser un directorio regular privado (0700), sin symlinks")
	}
	root, err := base.OpenRoot("evidence")
	if err != nil {
		return nil, err
	}
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(info, current) || !current.IsDir() || current.Mode().Perm() != 0700 {
		_ = root.Close()
		return nil, errors.New("directorio evidence cambió durante la apertura")
	}
	return root, nil
}
func privateArchiveFile(root *os.Root, name string) (os.FileInfo, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("%s debe ser un archivo regular privado (0600), sin symlinks", name)
	}
	return info, nil
}
func validHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
func digest(data []byte) string { hash := sha256.Sum256(data); return hex.EncodeToString(hash[:]) }

func readEvidence(ctx context.Context, root *os.Root, name string) ([]byte, Scan, error) {
	info, err := privateArchiveFile(root, name)
	if err != nil {
		return nil, Scan{}, err
	}
	if info.Size() > MaxXMLBytes {
		return nil, Scan{}, fmt.Errorf("%s excede límite XML", name)
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, Scan{}, err
	}
	current, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() || current.Mode().Perm() != 0600 {
		_ = file.Close()
		return nil, Scan{}, fmt.Errorf("%s cambió durante la apertura", name)
	}
	data, readErr := readArchiveBytes(ctx, file)
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, Scan{}, err
	}
	if digest(data) != strings.TrimSuffix(name, ".xml") {
		return nil, Scan{}, fmt.Errorf("evidencia %s corrupta: SHA256 no coincide", name)
	}
	scan, err := ParseNmap(bytes.NewReader(data))
	if err != nil {
		return nil, Scan{}, fmt.Errorf("evidencia %s: %w", name, err)
	}
	return data, scan, nil
}

type endpoint struct {
	host, protocol string
	port           int
}
type serviceKey struct{ name, product, version string }
type observationSet struct {
	endpoints map[endpoint]map[serviceKey]map[string]bool
	records   int
	// identified marca las variantes que alguna evidencia no adivinó.
	identified map[endpoint]map[serviceKey]bool
}

func newObservationSet() *observationSet {
	return &observationSet{endpoints: map[endpoint]map[serviceKey]map[string]bool{}, identified: map[endpoint]map[serviceKey]bool{}}
}

func summarize(ctx context.Context, scan Scan, hash string, all *observationSet) (Evidence, error) {
	hosts := map[string]bool{}
	seen := map[endpoint]bool{}
	type portObservation struct {
		protocol string
		port     int
		service  serviceKey
	}
	for _, host := range scan.Hosts {
		if err := ctx.Err(); err != nil {
			return Evidence{}, err
		}
		ips := map[string]bool{}
		for _, ip := range host.IPs() {
			if err := ctx.Err(); err != nil {
				return Evidence{}, err
			}
			ips[ip] = true
			hosts[ip] = true
		}
		// Deduplicate before forming IP/port pairs, so repeated XML elements cannot
		// force a quadratic expansion for a single logical observation.
		ports := map[portObservation]bool{}
		for _, port := range host.Ports {
			if err := ctx.Err(); err != nil {
				return Evidence{}, err
			}
			if port.State.Value != "open" {
				continue
			}
			observation := portObservation{port.Protocol, port.Number, serviceKey{port.Service.Name, port.Service.Product, port.Service.Version}}
			ports[observation] = ports[observation] || port.Service.Method != methodTable
		}
		for ip := range ips {
			for port, identified := range ports {
				if err := ctx.Err(); err != nil {
					return Evidence{}, err
				}
				key := endpoint{ip, port.protocol, port.port}
				seen[key] = true
				if all.endpoints[key] == nil {
					all.endpoints[key] = map[serviceKey]map[string]bool{}
				}
				if all.endpoints[key][port.service] == nil {
					if all.records >= MaxObservationRecords {
						return Evidence{}, fmt.Errorf("límite de %d observaciones normalizadas excedido", MaxObservationRecords)
					}
					all.endpoints[key][port.service] = map[string]bool{}
					all.records++
				}
				all.endpoints[key][port.service][hash] = true
				if identified {
					all.identify(key, port.service)
				}
			}
		}
	}
	return Evidence{SHA256: hash, File: filepath.Join("evidence", hash+".xml"), Hosts: sortedKeys(hosts), Observations: len(seen)}, nil
}
func (o *observationSet) identify(key endpoint, service serviceKey) {
	if o.identified[key] == nil {
		o.identified[key] = map[serviceKey]bool{}
	}
	o.identified[key][service] = true
}

func observationsFromCollection(ctx context.Context, collection Collection) (*observationSet, error) {
	all := newObservationSet()
	for _, finding := range collection.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key := endpoint{finding.Host, finding.Protocol, finding.Port}
		all.endpoints[key] = map[serviceKey]map[string]bool{}
		for _, service := range finding.Services {
			sources := map[string]bool{}
			for _, hash := range service.Evidence {
				sources[hash] = true
			}
			all.endpoints[key][serviceKey{service.Name, service.Product, service.Version}] = sources
			all.records++
			if !service.Guessed {
				all.identify(key, serviceKey{service.Name, service.Product, service.Version})
			}
		}
	}
	return all, nil
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	return keys
}
func normalize(all *observationSet) []Finding {
	findings := make([]Finding, 0, len(all.endpoints))
	for endpoint, services := range all.endpoints {
		finding := Finding{Host: endpoint.host, Protocol: endpoint.protocol, Port: endpoint.port, Services: []ServiceObservation{}}
		evidence := map[string]bool{}
		for service, sources := range services {
			finding.Services = append(finding.Services, ServiceObservation{Name: service.name, Product: service.product, Version: service.version, Evidence: sortedKeys(sources), Guessed: !all.identified[endpoint][service] && service != (serviceKey{})})
			for hash := range sources {
				evidence[hash] = true
			}
		}
		sort.Slice(finding.Services, func(i, j int) bool {
			a, b := finding.Services[i], finding.Services[j]
			if a.rank() != b.rank() {
				return a.rank() < b.rank()
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			if a.Product != b.Product {
				return a.Product < b.Product
			}
			return a.Version < b.Version
		})
		finding.Evidence = sortedKeys(evidence)
		findings = append(findings, finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		return a.Port < b.Port
	})
	return findings
}

// archive is one consistent read of the engagement evidence and state index.
type archive struct {
	collection Collection
	scans      []ScanState
	records    map[string]ScanRecord
	indexBytes int64
	total      int64
}

// loadArchive reparses and rehashes each XML. Scans with an index record must
// match their XML exactly; index records without XML are orphans. Scans without a
// record are legacy and keep HasState false.
func loadArchive(ctx context.Context, e *engagement.Engagement, base, root *os.Root) (archive, error) {
	empty := archive{collection: emptyCollection(), records: map[string]ScanRecord{}}
	records, indexBytes, err := readStateIndex(ctx, base)
	if err != nil {
		return empty, err
	}
	result := archive{collection: emptyCollection(), records: records, indexBytes: indexBytes, total: indexBytes}
	if result.total > MaxArchiveBytes {
		return empty, fmt.Errorf("colección excede %d bytes", MaxArchiveBytes)
	}
	all := newObservationSet()
	seen := map[string]bool{}
	if root != nil {
		dir, err := root.Open(".")
		if err != nil {
			return empty, err
		}
		entries, readErr := dir.ReadDir(maxArchiveEntries + 1)
		closeErr := dir.Close()
		if readErr != nil && readErr != io.EOF {
			return empty, readErr
		}
		if closeErr != nil {
			return empty, closeErr
		}
		if len(entries) > maxArchiveEntries {
			return empty, errors.New("demasiadas entradas en evidence")
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return empty, err
			}
			name := entry.Name()
			if name == ".import.lock" || strings.HasPrefix(name, ".import-") {
				// Never follow reserved temporary files, including while another importer
				// is active. Unexpected/private-mode failures still reject the archive.
				if _, err := privateArchiveFile(root, name); err != nil {
					if os.IsNotExist(err) {
						continue
					}
					return empty, err
				}
				continue
			}
			if !strings.HasSuffix(name, ".xml") || !validHash(strings.TrimSuffix(name, ".xml")) {
				return empty, fmt.Errorf("entrada desconocida en evidence: %s", name)
			}
			if len(result.collection.Evidence) >= MaxEvidenceFiles {
				return empty, fmt.Errorf("límite de %d evidencias excedido", MaxEvidenceFiles)
			}
			hash := strings.TrimSuffix(name, ".xml")
			data, scan, err := readEvidence(ctx, root, name)
			if err != nil {
				return empty, err
			}
			result.total += int64(len(data))
			if result.total > MaxArchiveBytes {
				return empty, fmt.Errorf("colección excede %d bytes", MaxArchiveBytes)
			}
			if err := validateScanScope(ctx, scan, e.Scope); err != nil {
				return empty, err
			}
			metadata, err := summarize(ctx, scan, hash, all)
			if err != nil {
				return empty, err
			}
			state := ScanState{Evidence: metadata}
			if record, ok := records[hash]; ok {
				rebuilt, err := buildScanRecord(scan, hash)
				if err != nil {
					return empty, fmt.Errorf("evidencia %s: %w", name, err)
				}
				want, err := rebuilt.fingerprint()
				if err != nil {
					return empty, err
				}
				got, err := record.fingerprint()
				if err != nil {
					return empty, err
				}
				if !bytes.Equal(want, got) {
					return empty, fmt.Errorf("estado indexado de %s no coincide con su XML", hash)
				}
				seen[hash] = true
				state.HasState = true
				state.Record = record
				state.guessed = guessedVariants(scan)
				for _, host := range scan.Hosts {
					if host.collapsedExamined() {
						state.collapsed = append(state.collapsed, host.IPs()...)
					}
				}
			}
			result.collection.Evidence = append(result.collection.Evidence, metadata)
			result.scans = append(result.scans, state)
		}
	}
	for hash := range records {
		if !seen[hash] {
			return empty, fmt.Errorf("estado indexado sin evidencia XML: %s", hash)
		}
	}
	result.collection.Findings = normalize(all)
	return result, ctx.Err()
}

// List reparses and rehashes every archived source. Invalid or newly out-of-scope
// evidence rejects the entire collection, never a silently filtered subset.
// Reading an engagement without evidence returns two empty, non-null arrays.
func List(ctx context.Context, dir string) (Collection, error) {
	loaded, err := readArchive(ctx, dir)
	if err != nil {
		return emptyCollection(), err
	}
	return loaded.collection, nil
}

// readArchive loads the archive read-only and revalidates it against the
// engagement's current scope, as List always has.
func readArchive(ctx context.Context, dir string) (archive, error) {
	empty := archive{collection: emptyCollection(), records: map[string]ScanRecord{}}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return empty, err
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return empty, err
	}
	defer base.Close()
	root, err := openEvidenceDir(e, false)
	if os.IsNotExist(err) {
		root, err = nil, nil
	}
	if err != nil {
		return empty, err
	}
	if root != nil {
		defer root.Close()
	}
	loaded, err := loadArchive(ctx, e, base, root)
	if err != nil {
		return empty, err
	}
	current, err := engagement.Load(e.Dir)
	if err != nil {
		return empty, err
	}
	if err := validateCollectionScope(ctx, loaded.collection, current.Scope); err != nil {
		return empty, err
	}
	return loaded, nil
}

func acquireImportLock(ctx context.Context, root *os.Root) (func() error, error) {
	timeout := time.NewTimer(2 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := lockfile.Create(root, ".import.lock")
		if err == nil {
			return func() error { return root.Remove(".import.lock") }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if _, err := privateArchiveFile(root, ".import.lock"); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeout.C:
			return nil, fmt.Errorf("archivo de evidencia ocupado (.import.lock, %s)", lockfile.Describe(root, ".import.lock"))
		case <-ticker.C:
		}
	}
}
func writeArchiveTemp(root *os.Root, data []byte) (string, error) {
	random := make([]byte, 12)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	name := ".import-" + hex.EncodeToString(random)
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = root.Remove(name)
		return "", err
	}
	return name, nil
}

// ImportNmap stores exact validated bytes under evidence/<sha256>.xml and the
// scan's complete state in the engagement's state index. Files are never
// overwritten. Invalid port states or scan times reject the XML before any write.
// A duplicate without an index record (legacy archive) is backfilled with an
// unknown import time.
func ImportNmap(ctx context.Context, dir string, reader io.Reader) (result ImportResult, retErr error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return result, err
	}
	data, err := readArchiveBytes(ctx, reader)
	if err != nil {
		return result, err
	}
	scan, err := ParseNmap(bytes.NewReader(data))
	if err != nil {
		return result, err
	}
	if err := validateScanScope(ctx, scan, e.Scope); err != nil {
		return result, err
	}
	hash := digest(data)
	metadata, err := summarize(ctx, scan, hash, newObservationSet())
	if err != nil {
		return result, err
	}
	record, err := buildScanRecord(scan, hash)
	if err != nil {
		return result, fmt.Errorf("evidencia %s: %w", hash, err)
	}
	base, err := os.OpenRoot(e.Dir)
	if err != nil {
		return result, err
	}
	defer base.Close()
	root, err := openEvidenceDir(e, true)
	if err != nil {
		return result, err
	}
	defer root.Close()
	release, err := acquireImportLock(ctx, root)
	if err != nil {
		return result, err
	}
	defer func() { retErr = errors.Join(retErr, release()) }()
	loaded, err := loadArchive(ctx, e, base, root)
	if err != nil {
		return result, err
	}
	collection, total := loaded.collection, loaded.total
	revalidate := func() error {
		current, err := engagement.Load(e.Dir)
		if err != nil {
			return err
		}
		if err := validateCollectionScope(ctx, collection, current.Scope); err != nil {
			return err
		}
		return validateScanScope(ctx, scan, current.Scope)
	}
	if err := revalidate(); err != nil {
		return result, err
	}
	for _, existing := range collection.Evidence {
		if existing.SHA256 == hash {
			if _, indexed := loaded.records[hash]; !indexed {
				// Legacy archive: backfill the state with unknown import time.
				records := copyRecords(loaded.records)
				records[hash] = record
				encoded, err := encodeStateIndex(records)
				if err != nil {
					return result, err
				}
				if total-loaded.indexBytes+int64(len(encoded)) > MaxArchiveBytes {
					return result, fmt.Errorf("índice de estados excedería %d bytes", MaxArchiveBytes)
				}
				if err := writeStateIndex(base, encoded); err != nil {
					return result, err
				}
			}
			return ImportResult{Evidence: existing, Created: false}, nil
		}
	}
	if len(collection.Evidence) >= MaxEvidenceFiles {
		return result, fmt.Errorf("límite de %d evidencias alcanzado", MaxEvidenceFiles)
	}
	if total+int64(len(data)) > MaxArchiveBytes {
		return result, fmt.Errorf("colección excedería %d bytes", MaxArchiveBytes)
	}
	combined, err := observationsFromCollection(ctx, collection)
	if err != nil {
		return result, err
	}
	if _, err := summarize(ctx, scan, hash, combined); err != nil {
		return result, err
	}
	importedAt := time.Now().UTC()
	record.ImportedAt = &importedAt
	records := copyRecords(loaded.records)
	records[hash] = record
	encoded, err := encodeStateIndex(records)
	if err != nil {
		return result, err
	}
	if total-loaded.indexBytes+int64(len(data))+int64(len(encoded)) > MaxArchiveBytes {
		return result, fmt.Errorf("colección con estado excedería %d bytes", MaxArchiveBytes)
	}
	temporary, err := writeArchiveTemp(root, data)
	if err != nil {
		return result, err
	}
	defer func() { retErr = errors.Join(retErr, root.Remove(temporary)) }()
	if err := revalidate(); err != nil {
		return result, err
	}
	filename := hash + ".xml"
	created := true
	if err := root.Link(temporary, filename); err != nil {
		if !os.IsExist(err) {
			return result, err
		}
		// Another writer outside this API may have published this name. Never
		// accept EEXIST without validating the actual, private, complete bytes.
		existing, _, err := readEvidence(ctx, root, filename)
		if err != nil {
			return result, err
		}
		if !bytes.Equal(existing, data) {
			return result, errors.New("contenido distinto bajo el mismo digest")
		}
		created = false
	}
	directory, err := root.Open(".")
	if err != nil {
		return result, err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return result, err
	}
	// The XML is published before its index record. A failure here leaves a legacy
	// scan, which a later duplicate import backfills.
	if err := writeStateIndex(base, encoded); err != nil {
		return result, fmt.Errorf("evidencia publicada sin registrar estado: %w", err)
	}
	return ImportResult{Evidence: metadata, Created: created}, nil
}

func copyRecords(source map[string]ScanRecord) map[string]ScanRecord {
	out := make(map[string]ScanRecord, len(source)+1)
	for hash, record := range source {
		out[hash] = record
	}
	return out
}
