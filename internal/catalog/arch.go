package catalog

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/huaritex/blackarch-cli/internal/install"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

// Origen de cada herramienta del catálogo.
const (
	OriginBlackArch = "blackarch"
	OriginArch      = "arch"
)

// arch_tools.json es una lista fija y revisada a mano de herramientas de
// seguridad que viven en los repos oficiales de Arch (core/extra) y no en el
// catálogo de BlackArch (nmap, sqlmap, hashcat, john, hydra...). Cada entrada
// se verificó contra la API de paquetes de Arch al armar la lista. No guarda
// versión: pacman es quien sabe qué versión hay en el repo.
//
//go:embed arch_tools.json
var archToolsJSON []byte

type archEntry struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Homepage    string `json:"homepage"`
}

// ArchTools devuelve la lista embebida con Origin "arch". Falla si el JSON
// embebido es inválido o trae un nombre que pacman rechazaría.
func ArchTools() ([]Tool, error) {
	dec := json.NewDecoder(bytes.NewReader(archToolsJSON))
	dec.DisallowUnknownFields()
	var entries []archEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("catalog: leer arch_tools.json: %w", err)
	}
	seen := make(map[string]bool, len(entries))
	tools := make([]Tool, 0, len(entries))
	for _, e := range entries {
		if err := install.ValidateNames([]string{e.Name}); err != nil {
			return nil, fmt.Errorf("catalog: arch_tools.json: %w", err)
		}
		if seen[e.Name] {
			return nil, fmt.Errorf("catalog: arch_tools.json: nombre duplicado %q", e.Name)
		}
		seen[e.Name] = true
		if e.Category == "" || e.Description == "" {
			return nil, fmt.Errorf("catalog: arch_tools.json: %q sin categoría o descripción", e.Name)
		}
		tools = append(tools, Tool{
			Name:        e.Name,
			Description: textsafe.Sanitize(e.Description),
			Category:    e.Category,
			Homepage:    textsafe.Sanitize(e.Homepage),
			Origin:      OriginArch,
		})
	}
	return tools, nil
}

// MergeArch añade a tools las herramientas de Arch cuyo nombre no exista ya
// en el catálogo de BlackArch: ante un conflicto gana BlackArch.
func MergeArch(tools []Tool) ([]Tool, error) {
	extra, err := ArchTools()
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(tools))
	for _, t := range tools {
		have[t.Name] = true
	}
	merged := append([]Tool(nil), tools...)
	for _, t := range extra {
		if !have[t.Name] {
			merged = append(merged, t)
		}
	}
	return merged, nil
}

// WithArch envuelve una fuente para que su resultado incluya la lista de Arch.
func WithArch(source CatalogSource) StatsSource { return archSource{inner: source} }

type archSource struct{ inner CatalogSource }

func (s archSource) Fetch(ctx context.Context) ([]Tool, error) {
	tools, _, err := s.FetchWithStats(ctx)
	return tools, err
}

func (s archSource) FetchWithStats(ctx context.Context) ([]Tool, ParseStats, error) {
	var (
		tools []Tool
		stats ParseStats
		err   error
	)
	if ss, ok := s.inner.(StatsSource); ok {
		tools, stats, err = ss.FetchWithStats(ctx)
	} else {
		tools, err = s.inner.Fetch(ctx)
	}
	if err != nil {
		return nil, stats, err
	}
	merged, err := MergeArch(tools)
	return merged, stats, err
}
