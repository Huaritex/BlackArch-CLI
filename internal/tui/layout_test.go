package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/store"
)

// Las vistas deben caber en una terminal de 80x24 sin desbordar.
func TestViewsFitSmallTerminal(t *testing.T) {
	const w, h = 80, 24
	tools := []store.Tool{{Name: "nmap", Category: "blackarch-scanner", Description: strings.Repeat("escáner de red ", 10), Origin: store.OriginArch}}
	base := func() Model {
		m := newTestAskModel(w, h)
		m.ready = true
		m.tools = tools
		m.categories = []store.Category{{Name: "blackarch-scanner", ToolCount: 1}}
		m.askResults = []assist.Recommendation{{Tool: tools[0], Reason: strings.Repeat("motivo largo ", 20)}}
		m.askQuery = "escanear puertos"
		return m.resized()
	}
	cases := map[string]func(Model) Model{
		"browse":  func(m Model) Model { m.mode = modeBrowse; return m },
		"ask":     func(m Model) Model { m.mode = modeAsk; return m },
		"results": func(m Model) Model { m.mode = modeAskResults; return m },
		"results-ai-failed": func(m Model) Model {
			m.mode = modeAskResults
			m.askAIFailure = strings.Repeat("proveedor caído ", 12)
			return m
		},
		"help": func(m Model) Model { m.mode = modeHelp; return m },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			out := setup(base()).View()
			if got := lipgloss.Height(out); got > h {
				t.Errorf("alto %d > %d", got, h)
			}
			if got := lipgloss.Width(out); got > w {
				t.Errorf("ancho %d > %d", got, w)
			}
		})
	}
}

func TestAskResultsShowsAIFailure(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.askResults = []assist.Recommendation{{Tool: store.Tool{Name: "nmap", Category: "c"}, Reason: "r"}}
	m.askAIFailure = "HTTP 402"
	if v := m.viewAskResults(); !strings.Contains(v, "proveedor de IA falló (HTTP 402)") {
		t.Fatalf("falta el aviso de fallo de IA:\n%s", v)
	}
	m.askAIFailure = ""
	if v := m.viewAskResults(); strings.Contains(v, "falló") {
		t.Fatalf("aviso espurio:\n%s", v)
	}
}
