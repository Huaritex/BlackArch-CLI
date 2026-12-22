package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// stateIndexName lives in the engagement root, not in evidence/, so evidence
// entries stay exactly one XML per scan. Schema 1 is the only version written.
const (
	stateIndexName   = "findings-state.json"
	stateIndexSchema = 1
	// MaxRecordPorts bounds endpoints (host x protocol x port) for one scan.
	MaxRecordPorts   = 1 << 18
	maxHostnames     = 16
	maxStateLabelLen = 48
)

// StateClass is the normalized meaning of one nmap port state.
type StateClass string

const (
	ClassOpen        StateClass = "open"
	ClassClosed      StateClass = "closed"
	ClassFiltered    StateClass = "filtered"
	ClassAmbiguous   StateClass = "ambiguous"
	ClassNotExamined StateClass = "not_examined"
)

// classifyPortState accepts the nmap port states. Values outside this set are
// rejected instead of being mapped silently.
func classifyPortState(raw string) (StateClass, error) {
	switch raw {
	case "open":
		return ClassOpen, nil
	case "closed":
		return ClassClosed, nil
	case "filtered":
		return ClassFiltered, nil
	case "open|filtered", "closed|filtered", "unfiltered":
		return ClassAmbiguous, nil
	}
	return "", fmt.Errorf("estado de puerto no reconocido %q", shortLabel(raw))
}

// shortLabel is for untrusted XML values echoed in errors: sanitized and bounded.
func shortLabel(raw string) string {
	clean := strings.Join(strings.Fields(textsafe.Sanitize(raw)), " ")
	runes := []rune(clean)
	if len(runes) > maxStateLabelLen {
		return string(runes[:maxStateLabelLen]) + "..."
	}
	return clean
}

type ServiceID struct {
	Name    string `json:"name"`
	Product string `json:"product"`
	Version string `json:"version"`
}
type ScanHost struct {
	IP        string   `json:"ip"`
	Status    string   `json:"status"`
	Hostnames []string `json:"hostnames"`
}
type ScanPort struct {
	Host     string    `json:"host"`
	Protocol string    `json:"protocol"`
	Port     int       `json:"port"`
	State    string    `json:"state"`
	Service  ServiceID `json:"service"`
}

// ScanRecord is the complete per-scan state, with every raw port state.
// ScanTime is runstats/finished@time; nil means the XML did not carry it.
// ImportedAt is when this archive recorded the scan; nil means unknown
// (backfilled from an archive created before the index existed).
type ScanRecord struct {
	SHA256     string     `json:"sha256"`
	ImportedAt *time.Time `json:"imported_at"`
	ScanTime   *time.Time `json:"scan_time"`
	Hosts      []ScanHost `json:"hosts"`
	Ports      []ScanPort `json:"ports"`
}

// ScanState pairs evidence metadata with its state. HasState is false for
// archives created before the state index: their state is unknown, never closed.
type ScanState struct {
	Evidence Evidence
	HasState bool
	Record   ScanRecord
	// collapsed lista las IP cuyos puertos nmap solo resumió en <extraports>.
	// Se deriva del XML en cada lectura; no forma parte del índice.
	collapsed []string
	// guessed marca las variantes adivinadas por puerto; también se deriva.
	guessed map[variantKey]bool
}

type stateIndexFile struct {
	Schema int          `json:"schema"`
	Scans  []ScanRecord `json:"scans"`
}

type endpointKey struct {
	Host     string
	Protocol string
	Port     int
}

type variantKey struct {
	endpointKey
	Service ServiceID
}

// buildScanRecord validates every port state and the scan time before anything
// is published. Equal duplicate endpoints are merged; conflicting ones fail.
func buildScanRecord(scan Scan, hash string) (ScanRecord, error) {
	record := ScanRecord{SHA256: hash, Hosts: []ScanHost{}, Ports: []ScanPort{}}
	if raw := scan.Stats.Finished.Time; raw != "" {
		seconds, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds <= 0 {
			return record, errors.New("runstats/finished@time no es un epoch válido")
		}
		scanTime := time.Unix(seconds, 0).UTC()
		record.ScanTime = &scanTime
	}
	hosts := map[string]ScanHost{}
	ports := map[variantKey]ScanPort{}
	states := map[endpointKey]string{}
	for _, host := range scan.Hosts {
		status := host.Status.State
		names := []string{}
		seenNames := map[string]bool{}
		for _, item := range host.Hostnames {
			name := strings.TrimSpace(item.Name)
			if name == "" || seenNames[name] {
				continue
			}
			seenNames[name] = true
			names = append(names, name)
		}
		if len(names) > maxHostnames {
			return record, fmt.Errorf("host excede %d hostnames", maxHostnames)
		}
		ips := host.IPs()
		for _, ip := range ips {
			if previous, ok := hosts[ip]; ok && previous.Status != status {
				return record, fmt.Errorf("host %s con estados distintos en el mismo XML", ip)
			}
			merged := hosts[ip]
			merged.IP, merged.Status = ip, status
			merged.Hostnames = mergeNames(merged.Hostnames, names)
			hosts[ip] = merged
		}
		// Deduplicate per XML host before expanding IP x port pairs. An endpoint keeps
		// every distinct service variant (as summarize does), but one raw state only:
		// conflicting states for the same endpoint are rejected, never resolved.
		perHost := map[variantKey]ScanPort{}
		hostStates := map[endpointKey]string{}
		for _, port := range host.Ports {
			if _, err := classifyPortState(port.State.Value); err != nil {
				return record, err
			}
			endpoint := endpointKey{Protocol: port.Protocol, Port: port.Number}
			if previous, ok := hostStates[endpoint]; ok && previous != port.State.Value {
				return record, fmt.Errorf("puerto %d/%s con estados distintos en el mismo host: %s y %s", port.Number, port.Protocol, shortLabel(previous), shortLabel(port.State.Value))
			}
			hostStates[endpoint] = port.State.Value
			candidate := ScanPort{Protocol: port.Protocol, Port: port.Number, State: port.State.Value,
				Service: ServiceID{Name: port.Service.Name, Product: port.Service.Product, Version: port.Service.Version}}
			perHost[variantKey{endpoint, candidate.Service}] = candidate
		}
		for _, ip := range ips {
			for key, candidate := range perHost {
				candidate.Host = ip
				endpoint := endpointKey{Host: ip, Protocol: key.Protocol, Port: key.Port}
				if previous, ok := states[endpoint]; ok && previous != candidate.State {
					return record, fmt.Errorf("endpoint %s %d/%s con estados distintos: %s y %s", ip, key.Port, key.Protocol, shortLabel(previous), shortLabel(candidate.State))
				}
				states[endpoint] = candidate.State
				ports[variantKey{endpoint, key.Service}] = candidate
				if len(ports) > MaxRecordPorts {
					return record, fmt.Errorf("escaneo excede %d endpoints", MaxRecordPorts)
				}
			}
		}
	}
	for _, host := range hosts {
		record.Hosts = append(record.Hosts, host)
	}
	for _, port := range ports {
		record.Ports = append(record.Ports, port)
	}
	sort.Slice(record.Hosts, func(i, j int) bool { return lessIP(record.Hosts[i].IP, record.Hosts[j].IP) })
	sort.Slice(record.Ports, func(i, j int) bool {
		a, b := record.Ports[i], record.Ports[j]
		if a.Host != b.Host {
			return lessIP(a.Host, b.Host)
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Service.Name != b.Service.Name {
			return a.Service.Name < b.Service.Name
		}
		if a.Service.Product != b.Service.Product {
			return a.Service.Product < b.Service.Product
		}
		return a.Service.Version < b.Service.Version
	})
	return record, nil
}

func mergeNames(current, extra []string) []string {
	out := append([]string{}, current...)
	for _, name := range extra {
		if !containsString(out, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func lessIP(a, b string) bool {
	x, errA := netip.ParseAddr(a)
	y, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return a < b
	}
	return x.Compare(y) < 0
}

// fingerprint covers only what the XML determines; ImportedAt is archive metadata.
func (r ScanRecord) fingerprint() ([]byte, error) {
	return json.Marshal(struct {
		ScanTime *time.Time `json:"scan_time"`
		Hosts    []ScanHost `json:"hosts"`
		Ports    []ScanPort `json:"ports"`
	}{r.ScanTime, r.Hosts, r.Ports})
}

// readStateIndex returns verified-shape records keyed by hash. A missing index is
// an empty archive of legacy scans, not an error.
func readStateIndex(ctx context.Context, base *os.Root) (map[string]ScanRecord, int64, error) {
	records := map[string]ScanRecord{}
	if _, err := base.Lstat(stateIndexName); os.IsNotExist(err) {
		return records, 0, nil
	}
	data, err := readPrivateBytes(ctx, base, stateIndexName, MaxArchiveBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("índice de estados: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var index stateIndexFile
	if err := decoder.Decode(&index); err != nil {
		return nil, 0, fmt.Errorf("índice de estados: %w", err)
	}
	if decoder.More() {
		return nil, 0, errors.New("índice de estados: contenido después del JSON")
	}
	if index.Schema != stateIndexSchema {
		return nil, 0, fmt.Errorf("índice de estados: esquema %d no soportado", index.Schema)
	}
	for _, record := range index.Scans {
		if !validHash(record.SHA256) {
			return nil, 0, errors.New("índice de estados: SHA256 inválido")
		}
		if _, ok := records[record.SHA256]; ok {
			return nil, 0, fmt.Errorf("índice de estados: SHA256 %s duplicado", record.SHA256)
		}
		if record.Hosts == nil {
			record.Hosts = []ScanHost{}
		}
		if record.Ports == nil {
			record.Ports = []ScanPort{}
		}
		for _, port := range record.Ports {
			if _, err := classifyPortState(port.State); err != nil {
				return nil, 0, fmt.Errorf("índice de estados %s: %w", record.SHA256, err)
			}
		}
		records[record.SHA256] = record
	}
	return records, int64(len(data)), nil
}

// encodeStateIndex produces deterministic bytes so repeated writes of the same
// records are byte-identical.
func encodeStateIndex(records map[string]ScanRecord) ([]byte, error) {
	index := stateIndexFile{Schema: stateIndexSchema, Scans: make([]ScanRecord, 0, len(records))}
	for _, record := range records {
		index.Scans = append(index.Scans, record)
	}
	sort.Slice(index.Scans, func(i, j int) bool { return index.Scans[i].SHA256 < index.Scans[j].SHA256 })
	data, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// writeStateIndex publishes a complete index with an atomic rename. The caller
// must hold the import lock.
func writeStateIndex(base *os.Root, data []byte) (retErr error) {
	temporary, err := writeArchiveTemp(base, data)
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, base.Remove(temporary))
		}
	}()
	if err := base.Rename(temporary, stateIndexName); err != nil {
		return err
	}
	directory, err := base.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

// readPrivateBytes applies the same private-file checks as readEvidence to an
// internal file, bounded by limit.
func readPrivateBytes(ctx context.Context, root *os.Root, name string, limit int) ([]byte, error) {
	info, err := privateArchiveFile(root, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > int64(limit) {
		return nil, fmt.Errorf("%s excede %d bytes", name, limit)
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	current, statErr := file.Stat()
	if statErr != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() || current.Mode().Perm() != 0600 {
		_ = file.Close()
		return nil, fmt.Errorf("%s cambió durante la apertura", name)
	}
	data, readErr := readBounded(ctx, file, limit)
	closeErr := file.Close()
	return data, errors.Join(readErr, closeErr)
}

// refTime is the date used for ordering and display, with its origin.
type refTime struct {
	At     *time.Time
	Source string
}

func timeOf(state ScanState) refTime {
	if state.Record.ScanTime != nil {
		return refTime{At: state.Record.ScanTime, Source: "scan_time"}
	}
	if state.Record.ImportedAt != nil {
		return refTime{At: state.Record.ImportedAt, Source: "imported_at"}
	}
	return refTime{Source: "unknown"}
}

// sortChronologically orders by scan time, then import time, then hash. The
// order is only a display and "latest observation" heuristic; diff does not use it.
func sortChronologically(states []ScanState) []int {
	indexes := make([]int, 0, len(states))
	for i, state := range states {
		if state.HasState {
			indexes = append(indexes, i)
		}
	}
	sort.SliceStable(indexes, func(a, b int) bool {
		x, y := states[indexes[a]], states[indexes[b]]
		tx, ty := effective(x), effective(y)
		if !tx.Equal(ty) {
			return tx.Before(ty)
		}
		return x.Evidence.SHA256 < y.Evidence.SHA256
	})
	return indexes
}

func effective(state ScanState) time.Time {
	if state.Record.ScanTime != nil {
		return *state.Record.ScanTime
	}
	if state.Record.ImportedAt != nil {
		return *state.Record.ImportedAt
	}
	return time.Time{}
}
