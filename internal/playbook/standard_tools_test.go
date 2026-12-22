package playbook

import (
	"slices"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/catalog"
)

// Las herramientas de referencia de cada tarea vienen de los repos de Arch.
func TestPlaybooksIncludeTheStandardTools(t *testing.T) {
	arch, err := catalog.ArchTools()
	if err != nil {
		t.Fatal(err)
	}
	for slug, tools := range map[string][]string{
		"network-scan":      {"nmap", "masscan"},
		"wifi-audit":        {"aircrack-ng"},
		"password-cracking": {"hashcat", "john"},
	} {
		p, ok, err := Get(slug)
		if err != nil || !ok {
			t.Fatal(slug, ok, err)
		}
		for _, tool := range tools {
			if !slices.ContainsFunc(p.Steps, func(s Step) bool { return s.Tool == tool }) {
				t.Errorf("%s no incluye %s", slug, tool)
			}
			if !slices.ContainsFunc(arch, func(a catalog.Tool) bool { return a.Name == tool }) {
				t.Errorf("%s no está en la lista de Arch: %s", tool, slug)
			}
		}
	}
}
