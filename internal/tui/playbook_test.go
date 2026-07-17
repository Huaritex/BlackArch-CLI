package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/huaritex/blackarch-cli/internal/playbook"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func newTestPlaybookModel(width, height int) Model {
	m := Model{
		spinner:         spinner.New(spinner.WithSpinner(spinner.Dot)),
		favorites:       map[string]bool{},
		installPassword: textinput.New(),
	}
	m.width, m.height = width, height
	return m
}

func TestHandlePlaybookListKey_EnterOpensDetail(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookList
	m.prevMode = modeBrowse
	m.playbooks = []playbook.Playbook{
		{Slug: "wifi-audit", Name: "Auditoría WiFi"},
		{Slug: "web-recon", Name: "Recon web"},
	}
	m.playbookIdx = 1

	newModel, cmd := m.handlePlaybookListKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modePlaybookDetail {
		t.Fatalf("mode = %v, se esperaba modePlaybookDetail", got.mode)
	}
	if got.pbCurrent.Slug != "web-recon" {
		t.Fatalf("pbCurrent = %+v, se esperaba web-recon (índice seleccionado)", got.pbCurrent)
	}
	if !got.pbLoading {
		t.Fatal("pbLoading debería quedar en true mientras se resuelven los pasos")
	}
	if cmd == nil {
		t.Fatal("openPlaybookDetail() debería disparar la resolución async de los pasos")
	}
}

func TestHandlePlaybookListKey_UpDownBounded(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookList
	m.playbooks = []playbook.Playbook{{Slug: "a"}, {Slug: "b"}}

	newModel, _ := m.handlePlaybookListKey(tea.KeyMsg{Type: tea.KeyUp})
	got := newModel.(Model)
	if got.playbookIdx != 0 {
		t.Fatalf("playbookIdx = %d, no debería bajar de 0", got.playbookIdx)
	}

	newModel, _ = got.handlePlaybookListKey(tea.KeyMsg{Type: tea.KeyDown})
	got = newModel.(Model)
	if got.playbookIdx != 1 {
		t.Fatalf("playbookIdx = %d, se esperaba 1", got.playbookIdx)
	}
}

// TestHandlePlaybookDetailKey_EnterOpensToolDetailAndBackReturns cubre el
// mismo flujo crítico que TestHandleAskResultsKey_EnterOpensDetailAndBackReturns:
// abrir el detalle de un paso y volver debe dejar al usuario de nuevo en los
// pasos del playbook, no en el browse.
func TestHandlePlaybookDetailKey_EnterOpensToolDetailAndBackReturns(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookDetail
	m.prevMode = modePlaybookList
	m.pbSteps = []playbook.ResolvedStep{
		{ToolName: "airgeddon", Tool: store.Tool{Name: "airgeddon", Category: "wireless"}, InCatalog: true},
	}

	newModel, cmd := m.handlePlaybookDetailKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modeDetail {
		t.Fatalf("mode = %v, se esperaba modeDetail", got.mode)
	}
	if got.detailTool.Name != "airgeddon" {
		t.Fatalf("detailTool = %+v, se esperaba airgeddon", got.detailTool)
	}
	if got.prevMode != modePlaybookDetail {
		t.Fatalf("prevMode = %v, se esperaba modePlaybookDetail para poder volver", got.prevMode)
	}
	if cmd == nil {
		t.Fatal("abrir detalle debería disparar la carga async de la documentación")
	}

	back, _ := got.handleDetailKey(tea.KeyMsg{Type: tea.KeyEsc})
	backModel := back.(Model)
	if backModel.mode != modePlaybookDetail {
		t.Fatalf("mode tras esc en detalle = %v, se esperaba volver a modePlaybookDetail", backModel.mode)
	}
}

func TestHandlePlaybookDetailKey_EnterOnMissingToolIsNoop(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookDetail
	m.pbSteps = []playbook.ResolvedStep{
		{ToolName: "no-existe", InCatalog: false},
	}

	newModel, cmd := m.handlePlaybookDetailKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := newModel.(Model)

	if got.mode != modePlaybookDetail {
		t.Fatalf("mode = %v, no debería abrirse un detalle para un paso sin herramienta en catálogo", got.mode)
	}
	if cmd != nil {
		t.Fatal("no debería dispararse ningún comando para un paso sin herramienta en catálogo")
	}
}

func TestHandlePlaybookDetailKey_InstallAllOpensBatchConfirm(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookDetail
	m.pbSteps = []playbook.ResolvedStep{
		{ToolName: "airgeddon", Tool: store.Tool{Name: "airgeddon"}, InCatalog: true},
		{ToolName: "no-existe", InCatalog: false},
		{ToolName: "hashcatch", Tool: store.Tool{Name: "hashcatch"}, InCatalog: true},
	}

	newModel, cmd := m.handlePlaybookDetailKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("I")})
	got := newModel.(Model)

	if got.mode != modeConfirmInstall {
		t.Fatalf("mode = %v, se esperaba modeConfirmInstall tras 'I'", got.mode)
	}
	want := []string{"airgeddon", "hashcatch"}
	if len(got.installTargets) != len(want) || got.installTargets[0] != want[0] || got.installTargets[1] != want[1] {
		t.Fatalf("installTargets = %v, se esperaba %v (solo los pasos InCatalog)", got.installTargets, want)
	}
	if got.installTarget != "" {
		t.Errorf("installTarget = %q, debería quedar vacío en una instalación en lote", got.installTarget)
	}
	if cmd == nil {
		t.Fatal("startBatchInstallConfirm() debería enfocar el input de contraseña")
	}
}

func TestViewConfirmInstall_ShowsBatchLabel(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modeConfirmInstall
	m.installTargets = []string{"airgeddon", "hashcatch"}

	view := m.viewConfirmInstall()
	if !strings.Contains(view, "2 herramientas") {
		t.Fatalf("viewConfirmInstall() con instalación en lote debería mencionar la cantidad de herramientas, got:\n%s", view)
	}
}

func TestViewPlaybookDetail_ShowsCatalogStatus(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode = modePlaybookDetail
	m.pbCurrent = playbook.Playbook{Name: "Auditoría WiFi", Description: "desc"}
	m.pbSteps = []playbook.ResolvedStep{
		{ToolName: "airgeddon", Tool: store.Tool{Name: "airgeddon"}, InCatalog: true, Note: "orquesta todo"},
		{ToolName: "no-existe", InCatalog: false, Note: "no debería romper nada"},
	}

	view := m.viewPlaybookDetail()
	if !strings.Contains(view, "en catálogo") {
		t.Error("viewPlaybookDetail() debería marcar el paso resuelto como 'en catálogo'")
	}
	if !strings.Contains(view, "no encontrada") {
		t.Error("viewPlaybookDetail() debería marcar el paso sin match como 'no encontrada'")
	}
}
