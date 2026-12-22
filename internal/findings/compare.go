package findings

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Change kinds for DiffEntry. open→filtered is reported as ChangeNotAccessible:
// the port is no longer reachable, which is not the same as confirmed closed.
const (
	ChangeNewOpen       = "nuevo_abierto"
	ChangeClosed        = "cerrado"
	ChangeNotAccessible = "cerrado_no_accesible"
	ChangeAmbiguous     = "ambiguo"
	ChangeNotExamined   = "no_examinado"
	ChangeService       = "cambio_servicio"
	ChangeOther         = "otro_cambio"
)

// ScanRef identifies one scan with the origin of its date.
type ScanRef struct {
	SHA256     string     `json:"sha256"`
	Time       *time.Time `json:"time"`
	TimeSource string     `json:"time_source"`
}

type DiffEntry struct {
	Change         string      `json:"change"`
	Host           string      `json:"host"`
	Protocol       string      `json:"protocol"`
	Port           int         `json:"port"`
	Before         string      `json:"before"`
	After          string      `json:"after"`
	BeforeServices []ServiceID `json:"before_services,omitempty"`
	AfterServices  []ServiceID `json:"after_services,omitempty"`
	BeforeGuessed  bool        `json:"before_guessed,omitempty"`
	AfterGuessed   bool        `json:"after_guessed,omitempty"`
}

type DiffResult struct {
	Chronology string         `json:"chronology"`
	Warnings   []string       `json:"warnings"`
	Before     ScanRef        `json:"before"`
	After      ScanRef        `json:"after"`
	Entries    []DiffEntry    `json:"entries"`
	Unchanged  int            `json:"unchanged"`
	Counts     map[string]int `json:"counts"`
}

type AssetPort struct {
	Protocol        string      `json:"protocol"`
	Port            int         `json:"port"`
	Services        []ServiceID `json:"services"`
	ObservedIn      ScanRef     `json:"observed_in"`
	SupportingScans []ScanRef   `json:"supporting_scans,omitempty"`
	// Guessed: Services solo se dedujo del número de puerto.
	Guessed bool `json:"guessed,omitempty"`
	// ServicesFrom: Services viene de un escaneo anterior porque el último solo
	// adivinó; PortGuess es esa adivinanza.
	ServicesFrom *ScanRef    `json:"services_from,omitempty"`
	PortGuess    []ServiceID `json:"port_guess,omitempty"`
}

type PortObservation struct {
	State    StateClass  `json:"state"`
	Services []ServiceID `json:"services,omitempty"`
	Guessed  bool        `json:"guessed,omitempty"`
	Evidence ScanRef     `json:"evidence"`
}

type IndeterminatePort struct {
	Protocol     string            `json:"protocol"`
	Port         int               `json:"port"`
	Observations []PortObservation `json:"observations"`
}

type Asset struct {
	Host               string              `json:"host"`
	Hostnames          []string            `json:"hostnames"`
	HostStatus         string              `json:"host_status"`
	LastSeen           ScanRef             `json:"last_seen"`
	OpenPorts          []AssetPort         `json:"open_ports"`
	IndeterminatePorts []IndeterminatePort `json:"indeterminate_ports,omitempty"`
}

type AssetsResult struct {
	Assets                      []Asset `json:"assets"`
	HostsWithoutOpenPorts       int     `json:"hosts_without_open_ports"`
	SkippedLegacy               int     `json:"skipped_legacy"`
	HostsWithIndeterminatePorts int     `json:"hosts_with_indeterminate_ports"`
	// Solo para CheckExposure; no forman parte del inventario publicado.
	examinedHosts, unexaminedHosts, ambiguousEndpoints int
}

// ListScans returns every archived scan in evidence order, the same order as
// Collection.Evidence and the E<n> labels of the report. Scope is revalidated.
func ListScans(ctx context.Context, dir string) ([]ScanState, error) {
	loaded, err := readArchive(ctx, dir)
	if err != nil {
		return nil, err
	}
	return loaded.scans, nil
}

func refOf(state ScanState) ScanRef {
	ref := timeOf(state)
	return ScanRef{SHA256: state.Evidence.SHA256, Time: ref.At, TimeSource: ref.Source}
}

// ScanListing pairs each display alias with its stable content identifier.
type ScanListing struct {
	Alias    string `json:"alias"`
	File     string `json:"file"`
	HasState bool   `json:"has_state"`
	ScanRef
}

func ListScanReferences(ctx context.Context, dir string) ([]ScanListing, error) {
	scans, err := ListScans(ctx, dir)
	if err != nil {
		return nil, err
	}
	rows := make([]ScanListing, 0, len(scans))
	for i, scan := range scans {
		rows = append(rows, ScanListing{
			Alias: fmt.Sprintf("E%d", i+1), File: scan.Evidence.File,
			HasState: scan.HasState, ScanRef: refOf(scan),
		})
	}
	return rows, nil
}

func chronology(before, after ScanRef) (string, []string) {
	warnings := []string{}
	switch {
	case before.TimeSource != "scan_time" || after.TimeSource != "scan_time" || before.Time == nil || after.Time == nil:
		return "ambiguous", []string{"Falta la fecha de escaneo en al menos una evidencia. La fecha de importación no establece cuándo se capturó. Se usó el orden indicado."}
	case before.Time.Equal(*after.Time):
		return "ambiguous", []string{"Las fechas de escaneo coinciden. Se usó el orden indicado."}
	case after.Time.Before(*before.Time):
		return "reversed", []string{"El escaneo indicado como después tiene una fecha de escaneo anterior. Se usó el orden indicado."}
	default:
		return "ordered_by_scan_time", warnings
	}
}

// resolveScan accepts E<n> (1-based, as in the report) or a unique lowercase hex
// prefix of at least 8 characters of the SHA256.
func resolveScan(scans []ScanState, selector string) (int, error) {
	if len(selector) > 1 && selector[0] == 'E' && strings.Trim(selector[1:], "0123456789") == "" {
		index, err := strconv.Atoi(selector[1:])
		if err != nil || index < 1 || index > len(scans) {
			return 0, fmt.Errorf("escaneo %s fuera de rango (1-%d)", selector, len(scans))
		}
		return index - 1, nil
	}
	if len(selector) < 8 || !validHexPrefix(selector) {
		return 0, fmt.Errorf("selector %q inválido: use E<n> o al menos 8 caracteres hexadecimales del SHA256", selector)
	}
	found := -1
	for i, scan := range scans {
		if strings.HasPrefix(scan.Evidence.SHA256, selector) {
			if found >= 0 {
				return 0, fmt.Errorf("selector %q ambiguo", selector)
			}
			found = i
		}
	}
	if found < 0 {
		return 0, fmt.Errorf("ningún escaneo coincide con %q", selector)
	}
	return found, nil
}

func validHexPrefix(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func lessEndpoint(a, b endpointKey) bool {
	if a.Host != b.Host {
		return lessIP(a.Host, b.Host)
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	return a.Port < b.Port
}

// endpointView is one scan's view of an endpoint: its class and every service
// variant observed for it.
type endpointView struct {
	class    StateClass
	services []ServiceID
	// guessed: abierto y con todos sus servicios adivinados por puerto.
	guessed bool
	// unidentified: ningún servicio identificado (adivinado o sin datos).
	unidentified bool
}

func viewsOf(state ScanState) (map[endpointKey]endpointView, error) {
	views := map[endpointKey]endpointView{}
	for _, port := range state.Record.Ports {
		class, err := classifyPortState(port.State)
		if err != nil {
			return nil, err
		}
		key := endpointKey{Host: port.Host, Protocol: port.Protocol, Port: port.Port}
		view, seen := views[key]
		view.class = class
		view.services = append(view.services, port.Service)
		guessed := class == ClassOpen && state.guessed[variantKey{key, port.Service}]
		view.guessed = guessed && (!seen || view.guessed)
		identified := !guessed && port.Service != (ServiceID{})
		view.unidentified = !identified && (!seen || view.unidentified)
		views[key] = view
	}
	return views, nil
}

func serviceSetsEqual(a, b []ServiceID) bool {
	if len(a) != len(b) {
		return false
	}
	return serviceSetKey(a) == serviceSetKey(b)
}

func serviceSetKey(services []ServiceID) string {
	labels := make([]string, 0, len(services))
	for _, service := range services {
		labels = append(labels, service.Name+"\x00"+service.Product+"\x00"+service.Version)
	}
	sort.Strings(labels)
	return strings.Join(labels, "\x01")
}

// Diff compares two scans of the same engagement. Arguments define before and
// after. Scans without a state record cannot be compared and are rejected.
func Diff(ctx context.Context, dir, beforeSelector, afterSelector string) (DiffResult, error) {
	result := DiffResult{Entries: []DiffEntry{}, Counts: map[string]int{}}
	scans, err := ListScans(ctx, dir)
	if err != nil {
		return result, err
	}
	first, err := resolveScan(scans, beforeSelector)
	if err != nil {
		return result, err
	}
	second, err := resolveScan(scans, afterSelector)
	if err != nil {
		return result, err
	}
	if first == second {
		return result, errors.New("seleccione dos escaneos distintos")
	}
	for _, index := range []int{first, second} {
		if !scans[index].HasState {
			return result, fmt.Errorf("evidencia %s sin estado completo: archivo anterior al índice de estados; reimporte el XML original para registrarlo", scans[index].Evidence.SHA256[:12])
		}
	}
	before, after := scans[first], scans[second]
	beforeViews, err := viewsOf(before)
	if err != nil {
		return result, err
	}
	afterViews, err := viewsOf(after)
	if err != nil {
		return result, err
	}
	result.Before, result.After = refOf(before), refOf(after)
	result.Chronology, result.Warnings = chronology(result.Before, result.After)
	keys := map[endpointKey]bool{}
	for key := range beforeViews {
		keys[key] = true
	}
	for key := range afterViews {
		keys[key] = true
	}
	ordered := make([]endpointKey, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Slice(ordered, func(i, j int) bool { return lessEndpoint(ordered[i], ordered[j]) })
	for _, key := range ordered {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		b, bOK := beforeViews[key]
		a, aOK := afterViews[key]
		if !bOK {
			b = endpointView{class: ClassNotExamined}
		}
		if !aOK {
			a = endpointView{class: ClassNotExamined}
		}
		if b.class == ClassNotExamined && a.class == ClassNotExamined {
			continue
		}
		change := classifyChange(b, a)
		if change == "" {
			result.Unchanged++
			continue
		}
		entry := DiffEntry{Change: change, Host: key.Host, Protocol: key.Protocol, Port: key.Port,
			Before: string(b.class), After: string(a.class)}
		if b.class == ClassOpen {
			entry.BeforeServices, entry.BeforeGuessed = b.services, b.guessed
		}
		if a.class == ClassOpen {
			entry.AfterServices, entry.AfterGuessed = a.services, a.guessed
		}
		result.Entries = append(result.Entries, entry)
		result.Counts[change]++
	}
	return result, nil
}

// classifyChange returns "" when the endpoint did not change.
func classifyChange(b, a endpointView) string {
	switch {
	case a.class == ClassOpen && b.class == ClassOpen:
		// Sin identificación en ambos lados no se puede afirmar un cambio.
		if a.unidentified || b.unidentified || serviceSetsEqual(b.services, a.services) {
			return ""
		}
		return ChangeService
	case a.class == ClassOpen:
		return ChangeNewOpen
	case b.class == ClassOpen:
		switch a.class {
		case ClassClosed:
			return ChangeClosed
		case ClassFiltered:
			return ChangeNotAccessible
		case ClassAmbiguous:
			return ChangeAmbiguous
		case ClassNotExamined:
			return ChangeNotExamined
		}
	case a.class == b.class:
		return ""
	}
	return ChangeOther
}

type assetObservation struct {
	view endpointView
	scan int
}

// Latest candidates are the newest dated observations plus all undated ones.
// Import time is archival metadata and does not eliminate a candidate.
func addAssetObservation(current []assetObservation, next assetObservation, scans []ScanState) []assetObservation {
	date := scans[next.scan].Record.ScanTime
	if date == nil {
		return append(current, next)
	}
	for _, item := range current {
		previous := scans[item.scan].Record.ScanTime
		if previous != nil && previous.After(*date) {
			return current
		}
	}
	kept := current[:0]
	for _, item := range current {
		previous := scans[item.scan].Record.ScanTime
		if previous == nil || !previous.Before(*date) {
			kept = append(kept, item)
		}
	}
	return append(kept, next)
}

// Assets reports confirmed open observations and conflicting latest candidates.
func Assets(ctx context.Context, dir string) (AssetsResult, error) {
	result := AssetsResult{Assets: []Asset{}}
	scans, err := ListScans(ctx, dir)
	if err != nil {
		return result, err
	}
	for _, scan := range scans {
		if !scan.HasState {
			result.SkippedLegacy++
		}
	}
	type listing struct {
		scan   int
		status string
		names  []string
	}
	observed := map[endpointKey][]assetObservation{}
	listed := map[string]listing{}
	examined := map[string]bool{}
	// identified es el último servicio identificado de cada puerto aún abierto.
	identified := map[endpointKey]assetObservation{}
	for _, index := range sortChronologically(scans) {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		state := scans[index]
		for _, host := range state.Record.Hosts {
			listed[host.IP] = listing{scan: index, status: host.Status, names: host.Hostnames}
		}
		views, err := viewsOf(state)
		if err != nil {
			return result, err
		}
		for _, ip := range state.collapsed {
			examined[ip] = true
		}
		for key, view := range views {
			examined[key.Host] = true
			observed[key] = addAssetObservation(observed[key], assetObservation{view: view, scan: index}, scans)
			switch {
			case view.class != ClassOpen:
				delete(identified, key)
			case !view.unidentified:
				identified[key] = assetObservation{view: view, scan: index}
			}
		}
	}
	openByHost := map[string][]AssetPort{}
	conflictsByHost := map[string][]IndeterminatePort{}
	for key, candidates := range observed {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		// Lo no identificado no compite con un servicio identificado; entre lo no
		// identificado, una adivinanza informa más que nada.
		first := candidates[0]
		for _, item := range candidates {
			if !item.view.unidentified {
				first = item
				break
			}
			if item.view.guessed {
				first = item
			}
		}
		conflict := false
		for _, other := range candidates {
			if first.view.class != other.view.class ||
				(first.view.class == ClassOpen && !first.view.unidentified && !other.view.unidentified && !serviceSetsEqual(first.view.services, other.view.services)) {
				conflict = true
				break
			}
		}
		if conflict {
			port := IndeterminatePort{Protocol: key.Protocol, Port: key.Port}
			for _, item := range candidates {
				port.Observations = append(port.Observations, PortObservation{
					State: item.view.class, Services: item.view.services, Guessed: item.view.guessed, Evidence: refOf(scans[item.scan]),
				})
			}
			conflictsByHost[key.Host] = append(conflictsByHost[key.Host], port)
			continue
		}
		if first.view.class == ClassAmbiguous {
			result.ambiguousEndpoints++
		}
		if first.view.class == ClassOpen {
			port := AssetPort{Protocol: key.Protocol, Port: key.Port, Services: first.view.services, Guessed: first.view.guessed, ObservedIn: refOf(scans[first.scan])}
			if earlier, ok := identified[key]; ok && first.view.unidentified {
				from := refOf(scans[earlier.scan])
				if first.view.guessed {
					port.PortGuess = first.view.services
				}
				port.Services, port.ServicesFrom, port.Guessed = earlier.view.services, &from, false
			}
			if len(candidates) > 1 {
				for _, item := range candidates {
					port.SupportingScans = append(port.SupportingScans, refOf(scans[item.scan]))
				}
			}
			openByHost[key.Host] = append(openByHost[key.Host], port)
		}
	}
	for ip, seen := range listed {
		ports, conflicts := openByHost[ip], conflictsByHost[ip]
		switch {
		case examined[ip]:
			result.examinedHosts++
		case seen.status != "down":
			result.unexaminedHosts++
		}
		if len(ports) == 0 && len(conflicts) == 0 {
			result.HostsWithoutOpenPorts++
			continue
		}
		if len(conflicts) > 0 {
			result.HostsWithIndeterminatePorts++
		}
		if ports == nil {
			ports = []AssetPort{}
		}
		sort.Slice(ports, func(i, j int) bool {
			if ports[i].Protocol != ports[j].Protocol {
				return ports[i].Protocol < ports[j].Protocol
			}
			return ports[i].Port < ports[j].Port
		})
		sort.Slice(conflicts, func(i, j int) bool {
			if conflicts[i].Protocol != conflicts[j].Protocol {
				return conflicts[i].Protocol < conflicts[j].Protocol
			}
			return conflicts[i].Port < conflicts[j].Port
		})
		result.Assets = append(result.Assets, Asset{
			Host: ip, Hostnames: seen.names, HostStatus: seen.status,
			LastSeen: refOf(scans[seen.scan]), OpenPorts: ports, IndeterminatePorts: conflicts,
		})
	}
	sort.Slice(result.Assets, func(i, j int) bool {
		return lessIP(result.Assets[i].Host, result.Assets[j].Host)
	})
	return result, nil
}
