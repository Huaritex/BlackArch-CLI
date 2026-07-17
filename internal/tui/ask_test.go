package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/huaritex/blackarch-cli/internal/assist"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func newTestAskModel(width, height int) Model {
	m := Model{
		spinner:   spinner.New(spinner.WithSpinner(spinner.Dot)),
		askInput:  textinput.New(),
		favorites: map[string]bool{},
	}
	m.width, m.height = width, height
	return m
}

func TestHandleAskInputKey_EnterStartsQuery(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAsk
	m.prevMode = modeBrowse
	m.askInput.SetValue("capturar handshake wpa2")

	newModel, cmd := m.handleAskInputKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modeAskResults {
		t.Fatalf("mode = %v, se esperaba modeAskResults", got.mode)
	}
	if !got.loadingAsk {
		t.Fatal("loadingAsk debería quedar en true al disparar la consulta")
	}
	if got.askQuery != "capturar handshake wpa2" {
		t.Fatalf("askQuery = %q, se esperaba la consulta ingresada", got.askQuery)
	}
	if cmd == nil {
		t.Fatal("handleAskInputKey() debería devolver un tea.Cmd para resolver la consulta")
	}
}

func TestHandleAskInputKey_EmptyQueryDoesNothing(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAsk
	m.askInput.SetValue("   ")

	newModel, _ := m.handleAskInputKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modeAsk {
		t.Fatalf("mode = %v, una consulta vacía (solo espacios) no debería avanzar a modeAskResults", got.mode)
	}
}

func TestHandleAskInputKey_EscReturnsToPrevMode(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAsk
	m.prevMode = modeBrowse
	m.askInput.SetValue("algo")

	newModel, _ := m.handleAskInputKey(tea.KeyMsg{Type: tea.KeyEsc})
	got := newModel.(Model)

	if got.mode != modeBrowse {
		t.Fatalf("mode = %v, se esperaba volver a modeBrowse", got.mode)
	}
}

// TestHandleAskResultsKey_EnterOpensDetailAndBackReturns cubre el flujo
// completo que motivó el refactor de openDetail -> openDetailFor y el
// cambio de handleDetailKey para usar prevMode en vez de modeBrowse fijo:
// abrir el detalle de una recomendación y volver debe dejar al usuario de
// nuevo en los resultados del asistente, no en el browse de 3 paneles.
func TestHandleAskResultsKey_EnterOpensDetailAndBackReturns(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.prevMode = modeBrowse
	m.askResults = []assist.Recommendation{
		{Tool: store.Tool{Name: "aircrack-ng", Category: "wireless"}, Reason: "captura handshakes"},
	}

	newModel, cmd := m.handleAskResultsKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modeDetail {
		t.Fatalf("mode = %v, se esperaba modeDetail tras enter sobre un resultado", got.mode)
	}
	if got.detailTool.Name != "aircrack-ng" {
		t.Fatalf("detailTool = %+v, se esperaba aircrack-ng", got.detailTool)
	}
	if got.prevMode != modeAskResults {
		t.Fatalf("prevMode = %v, se esperaba modeAskResults para poder volver", got.prevMode)
	}
	if cmd == nil {
		t.Fatal("abrir detalle debería disparar la carga async de la documentación")
	}

	back, _ := got.handleDetailKey(tea.KeyMsg{Type: tea.KeyEsc})
	backModel := back.(Model)
	if backModel.mode != modeAskResults {
		t.Fatalf("mode tras esc en detalle = %v, se esperaba volver a modeAskResults", backModel.mode)
	}
}

func TestHandleAskResultsKey_UpDownMoveSelection(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.askResults = []assist.Recommendation{
		{Tool: store.Tool{Name: "tool-a"}},
		{Tool: store.Tool{Name: "tool-b"}},
	}

	newModel, _ := m.handleAskResultsKey(tea.KeyMsg{Type: tea.KeyDown})
	got := newModel.(Model)
	if got.askIdx != 1 {
		t.Fatalf("askIdx = %d, se esperaba 1 tras mover hacia abajo", got.askIdx)
	}

	newModel, _ = got.handleAskResultsKey(tea.KeyMsg{Type: tea.KeyDown})
	got = newModel.(Model)
	if got.askIdx != 1 {
		t.Fatalf("askIdx = %d, no debería pasar del último resultado", got.askIdx)
	}
}

func TestHandleAskResultsKey_IgnoredWhileLoading(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.loadingAsk = true
	m.askResults = []assist.Recommendation{{Tool: store.Tool{Name: "tool-a"}}}

	newModel, _ := m.handleAskResultsKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)
	if got.mode != modeAskResults {
		t.Fatalf("mode = %v, mientras carga no debería poder abrirse un detalle", got.mode)
	}
}

func TestViewAskResults_ShowsAIWarningOnlyWhenFromAI(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.askQuery = "capturar handshake wpa2"
	m.askResults = []assist.Recommendation{
		{Tool: store.Tool{Name: "aircrack-ng", Category: "wireless"}, Reason: "captura handshakes"},
	}
	m.askFromAI = true

	view := m.viewAskResults()
	if !strings.Contains(view, assist.Warning) {
		t.Fatal("viewAskResults() con fromAI=true debería mostrar assist.Warning")
	}

	m.askFromAI = false
	view = m.viewAskResults()
	if strings.Contains(view, assist.Warning) {
		t.Fatal("viewAskResults() con fromAI=false no debería mostrar assist.Warning")
	}
	if !strings.Contains(view, "sin ranking por IA") {
		t.Fatal("viewAskResults() con fromAI=false debería aclarar que no hay ranking por IA")
	}
}

func TestViewAskResults_ShowsEmptyStateMessage(t *testing.T) {
	m := newTestAskModel(100, 30)
	m.mode = modeAskResults
	m.askQuery = "algo sin resultados"

	view := m.viewAskResults()
	if !strings.Contains(view, "No encontré herramientas") {
		t.Fatal("viewAskResults() sin resultados debería mostrar el mensaje de catálogo sin coincidencias")
	}
}
