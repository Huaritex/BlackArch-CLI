// Package localstate detects local readiness without changing network state.
package localstate

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/playbook"
)

type PackageReader interface {
	Installed(context.Context) ([]string, error)
}
type Tool struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Source    string `json:"source"`
	Path      string `json:"path,omitempty"`
	// Unknown: no instalada según lo observable, pero el gestor de paquetes no
	// pudo consultarse, así que no se puede afirmar que falte.
	Unknown bool `json:"unknown,omitempty"`
}

// Summary counts the inventoried tools.
type Summary struct {
	Total     int `json:"total"`
	Installed int `json:"installed"`
	Missing   int `json:"missing"`
	// Unknown (subconjunto de Missing) cuenta herramientas sin confirmar por
	// falta de acceso a pacman.
	Unknown int `json:"unknown,omitempty"`
}

// Estados de un paso de playbook. "installed" no depende del catálogo:
// una herramienta de repos Arch (nmap) cuenta como instalada.
const (
	StateInstalled        = "installed"
	StateMissing          = "missing"
	StateMissingNoCatalog = "missing_not_in_catalog"
	StateUnknown          = "unknown"
)

// StepStatus is the local state of one playbook step.
type StepStatus struct {
	Tool      string `json:"tool"`
	State     string `json:"state"`
	Installed bool   `json:"installed"`
	Source    string `json:"source"`
	Path      string `json:"path,omitempty"`
}

// ClassifyTool combines local detection with catalog membership. catalog nil
// means the catalog is unavailable: a missing tool is then "unknown", never
// reported as absent from the catalog.
func ClassifyTool(t Tool, catalog map[string]bool) StepStatus {
	st := StepStatus{Tool: t.Name, Installed: t.Installed, Source: t.Source, Path: t.Path}
	switch {
	case t.Installed:
		st.State = StateInstalled
	case t.Unknown:
		// pacman no disponible: nunca "missing" (no se ofrecería instalar a ciegas).
		st.State = StateUnknown
	case catalog == nil:
		st.State = StateUnknown
	case catalog[t.Name]:
		st.State = StateMissing
	default:
		st.State = StateMissingNoCatalog
	}
	return st
}

// PackageWarning es el aviso único cuando pacman no pudo consultarse; lo usan
// Detect y PlaybookStatusWithWarnings para un criterio coherente.
func PackageWarning(err error) string {
	return fmt.Sprintf("paquetes no disponibles: %v; detección por ejecutable (las herramientas no encontradas figuran como desconocidas)", err)
}

// PlaybookStatus evaluates only the tools of one playbook, in step order and
// without duplicates. Does not require the catalog.
func PlaybookStatus(ctx context.Context, book playbook.Playbook, pm PackageReader, catalog map[string]bool) ([]StepStatus, error) {
	steps, _, err := PlaybookStatusWithWarnings(ctx, book, pm, catalog)
	return steps, err
}

// PlaybookStatusWithWarnings es PlaybookStatus más los avisos. Si pacman falla,
// las herramientas no halladas en PATH son StateUnknown (no StateMissing).
func PlaybookStatusWithWarnings(ctx context.Context, book playbook.Playbook, pm PackageReader, catalog map[string]bool) ([]StepStatus, []string, error) {
	warnings := []string{}
	packages, err := pm.Installed(ctx)
	if err != nil {
		warnings = append(warnings, PackageWarning(err))
	}
	snap := Inventory(nil, []playbook.Playbook{book}, packages, err == nil, exec.LookPath)
	byName := map[string]Tool{}
	for _, t := range snap.Tools {
		byName[t.Name] = t
	}
	seen := map[string]bool{}
	out := []StepStatus{}
	for _, step := range book.Steps {
		if seen[step.Tool] {
			continue
		}
		seen[step.Tool] = true
		out = append(out, ClassifyTool(byName[step.Tool], catalog))
	}
	return out, warnings, ctx.Err()
}

// Filter modes for Snapshot.Filter.
const (
	FilterAll       = ""
	FilterInstalled = "installed"
	FilterMissing   = "missing"
	FilterSummary   = "summary"
)

// Filter returns a copy whose Tools list is reduced; Summary and Missing are kept.
func (s Snapshot) Filter(mode string) Snapshot {
	if mode == FilterAll {
		return s
	}
	kept := []Tool{}
	for _, t := range s.Tools {
		if (mode == FilterInstalled && t.Installed) || (mode == FilterMissing && !t.Installed) {
			kept = append(kept, t)
		}
	}
	s.Tools = kept
	return s
}

type Interface struct {
	Name          string   `json:"name"`
	Addresses     []string `json:"addresses"`
	Up            bool     `json:"up"`
	Wireless      bool     `json:"wireless"`
	MonitorActive bool     `json:"monitor_active"`
}
type Snapshot struct {
	Tools          []Tool              `json:"tools"`
	Missing        map[string][]string `json:"missing_by_playbook"`
	Interfaces     []Interface         `json:"interfaces"`
	MonitorSupport string              `json:"monitor_support"`
	Warnings       []string            `json:"warnings"`
	Summary        Summary             `json:"summary"`
}

// Inventory uses package metadata when available, with executable lookup as fallback.
// Package names and executable names may differ: the source field makes this explicit.
func Inventory(names []string, books []playbook.Playbook, packages []string, packageKnown bool, lookPath func(string) (string, error)) Snapshot {
	s := Snapshot{Tools: []Tool{}, Missing: map[string][]string{}, Interfaces: []Interface{}, Warnings: []string{}, MonitorSupport: "unknown"}
	installed := map[string]bool{}
	for _, p := range packages {
		installed[p] = true
	}
	known := map[string]bool{}
	for _, name := range names {
		known[name] = true
	}
	for _, b := range books {
		for _, step := range b.Steps {
			known[step.Tool] = true
		}
	}
	names = names[:0]
	for n := range known {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := Tool{Name: n, Source: "executable"}
		if packageKnown && installed[n] {
			t.Installed = true
			t.Source = "package"
		} else if lookPath != nil {
			// Paquete desconocido o ausente: el ejecutable en PATH es evidencia
			// válida (nombre de paquete y binario pueden diferir).
			if path, err := lookPath(n); err == nil {
				t.Installed = true
				t.Path = path
			}
		}
		if !t.Installed && packageKnown {
			t.Source = "package"
		}
		t.Unknown = !t.Installed && !packageKnown
		s.Tools = append(s.Tools, t)
		installed[n] = t.Installed
		s.Summary.Total++
		if t.Installed {
			s.Summary.Installed++
		} else {
			s.Summary.Missing++
			if t.Unknown {
				s.Summary.Unknown++
			}
		}
	}
	for _, b := range books {
		s.Missing[b.Slug] = []string{}
		missing := map[string]bool{}
		for _, step := range b.Steps {
			if !installed[step.Tool] && !missing[step.Tool] {
				missing[step.Tool] = true
				s.Missing[b.Slug] = append(s.Missing[b.Slug], step.Tool)
			}
		}
	}
	return s
}

func Detect(ctx context.Context, names []string, books []playbook.Playbook, pm PackageReader) (Snapshot, error) {
	packages, err := pm.Installed(ctx)
	s := Inventory(names, books, packages, err == nil, exec.LookPath)
	if err != nil {
		s.Warnings = append(s.Warnings, PackageWarning(err))
	}
	iw := trustedIW()
	interfaces, err := net.Interfaces()
	if err != nil {
		return s, fmt.Errorf("interfaces: %w", err)
	}
	for _, i := range interfaces {
		item := Interface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Addresses: []string{}}
		addrs, e := i.Addrs()
		if e != nil {
			s.Warnings = append(s.Warnings, e.Error())
		}
		for _, a := range addrs {
			item.Addresses = append(item.Addresses, a.String())
		}
		_, e = os.Stat(filepath.Join("/sys/class/net", i.Name, "wireless"))
		item.Wireless = e == nil
		if item.Wireless {
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			out, e := iwOutput(c, iw, "dev", i.Name, "info")
			cancel()
			if e == nil {
				item.MonitorActive = strings.Contains(string(out), "type monitor")
			}
		}
		s.Interfaces = append(s.Interfaces, item)
	}
	if iw != "" {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		out, e := iwOutput(c, iw, "list")
		if e == nil {
			s.MonitorSupport = "unsupported"
			if MonitorSupported(string(out)) {
				s.MonitorSupport = "supported"
			}
		} else {
			s.Warnings = append(s.Warnings, "no se pudieron consultar capacidades WiFi: "+e.Error())
		}
	}
	return s, ctx.Err()
}

// iwCandidates son rutas absolutas de sistema para `iw`; no se resuelve desde
// PATH para que un PATH manipulado no ejecute un binario arbitrario.
var iwCandidates = []string{"/usr/bin/iw", "/usr/sbin/iw", "/sbin/iw", "/bin/iw"}

// trustedIW devuelve la ruta absoluta de iw si es un ejecutable regular en una
// ubicación de sistema, o "" si no existe.
func trustedIW() string {
	for _, p := range iwCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func iwOutput(ctx context.Context, iw string, args ...string) ([]byte, error) {
	if iw == "" {
		return nil, fmt.Errorf("iw no disponible")
	}
	return exec.CommandContext(ctx, iw, args...).Output()
}

// MonitorSupported only inspects supported modes, not an unrelated word in iw output.
func MonitorSupported(output string) bool {
	inModes := false
	for _, line := range strings.Split(output, "\n") {
		t := strings.TrimSpace(line)
		if t == "Supported interface modes:" {
			inModes = true
			continue
		}
		if inModes {
			if strings.HasPrefix(t, "*") {
				if strings.TrimSpace(strings.TrimPrefix(t, "*")) == "monitor" {
					return true
				}
			} else if t != "" {
				inModes = false
			}
		}
	}
	return false
}
