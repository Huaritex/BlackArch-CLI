// Package capabilities exposes reviewed documentation about catalog tools.
package capabilities

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/huaritex/blackarch-cli/internal/store"
)

const (
	Documentation = "documentation"
	BinaryTest    = "binary_test"
)

type Card struct {
	Version             string   `json:"reviewed_catalog_version"`
	Summary             string   `json:"summary"`
	Inputs              []string `json:"inputs"`
	Outputs             []string `json:"outputs"`
	Privileges          string   `json:"privileges"`
	Source              string   `json:"source"`
	Evidence            string   `json:"evidence"`
	Tasks               []string `json:"tasks"`
	Verification        string   `json:"verification"`
	TestedBinaryVersion string   `json:"tested_binary_version,omitempty"`
	TestReference       string   `json:"test_reference,omitempty"`
}

type Entry struct {
	Tool   store.Tool `json:"tool"`
	Status string     `json:"status"`
	Card   *Card      `json:"card,omitempty"`
}

//go:embed cards.json
var data []byte

func Load() (map[string]Card, error) {
	var cards map[string]Card
	if err := json.Unmarshal(data, &cards); err != nil {
		return nil, err
	}
	for name, card := range cards {
		if err := card.validateVerification(); err != nil {
			return nil, fmt.Errorf("ficha %q: %w", name, err)
		}
	}
	return cards, nil
}

func Describe(tool store.Tool, cards map[string]Card) Entry {
	card, ok := cards[tool.Name]
	if !ok {
		return Entry{Tool: tool, Status: "unknown"}
	}
	status := "documented"
	if tool.Version != card.Version {
		status = "stale"
	}
	return Entry{Tool: tool, Status: status, Card: &card}
}

func Matches(tool store.Tool, cards map[string]Card, input, output string) bool {
	card, ok := cards[tool.Name]
	return ok && card.Version == tool.Version &&
		(input == "" || slices.Contains(card.Inputs, input)) &&
		(output == "" || slices.Contains(card.Outputs, output))
}

func (c Card) validateVerification() error {
	switch c.Verification {
	case Documentation:
		if c.TestedBinaryVersion != "" || c.TestReference != "" {
			return fmt.Errorf("una revisión documental no puede declarar una prueba de binario")
		}
	case BinaryTest:
		if strings.TrimSpace(c.TestedBinaryVersion) == "" || strings.TrimSpace(c.TestReference) == "" {
			return fmt.Errorf("la prueba de binario requiere versión y referencia reproducible")
		}
	default:
		return fmt.Errorf("tipo de verificación desconocido: %q", c.Verification)
	}
	return nil
}

type Revision struct {
	Tool            string `json:"tool"`
	ReviewedVersion string `json:"reviewed_catalog_version"`
	CatalogVersion  string `json:"catalog_version"`
}

func StaleCards(tools []store.Tool, cards map[string]Card) []Revision {
	revisions := []Revision{}
	for _, tool := range tools {
		if card, ok := cards[tool.Name]; ok && card.Version != tool.Version {
			revisions = append(revisions, Revision{
				Tool: tool.Name, ReviewedVersion: card.Version, CatalogVersion: tool.Version,
			})
		}
	}
	sort.Slice(revisions, func(i, j int) bool { return revisions[i].Tool < revisions[j].Tool })
	return revisions
}
