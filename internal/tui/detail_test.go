package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"

	"github.com/huaritex/blackarch-cli/internal/docs"
	"github.com/huaritex/blackarch-cli/internal/store"
)

func newTestDetailModel(width, height int) Model {
	m := Model{
		spinner: spinner.New(spinner.WithSpinner(spinner.Dot)),
	}
	m.width, m.height = width, height
	m.mode = modeDetail
	m.detailTool = store.Tool{Name: "mytool", Category: "misc", Version: "1.0"}
	m.detailBody = viewport.New(0, 0)
	return m
}

// TestViewDetail_AIGeneratedBannerFitsHeight cubre la regresión encontrada
// en revisión: el banner de aviso de IA (2 líneas de texto + 1 de
// separador) no estaba descontado de detailSize(), así que viewDetail()
// terminaba renderizando más líneas que m.height cuando el doc era
// ai_generated, provocando que Bubbletea hiciera scroll/parpadeara en cada
// re-render. Simula lo que hace docLoadedMsg en update.go tras cargar un
// documento generado por IA.
func TestViewDetail_AIGeneratedBannerFitsHeight(t *testing.T) {
	m := newTestDetailModel(100, 30)
	m.detailSource = docs.SourceAIGenerated

	_, dh := m.detailBodySize()
	m.detailBody.Height = dh
	m.detailBody.SetContent("contenido de ejemplo\nlínea 2\nlínea 3")

	got := lipgloss.Height(m.viewDetail())
	if got > m.height {
		t.Fatalf("viewDetail() con banner de IA ocupa %d líneas, excede la altura de la terminal (%d)", got, m.height)
	}
}

// TestViewDetail_AIGeneratedBannerFitsAfterResize cubre específicamente que
// un resize de la terminal mientras se está viendo un doc ya cargado y
// generado por IA no reintroduzca el desborde: resized() debe usar
// detailBodySize() (que descuenta el banner), no detailSize() a secas.
func TestViewDetail_AIGeneratedBannerFitsAfterResize(t *testing.T) {
	m := newTestDetailModel(100, 30)
	m.detailSource = docs.SourceAIGenerated

	m = m.resized()
	m.detailBody.SetContent("contenido de ejemplo\nlínea 2\nlínea 3")

	got := lipgloss.Height(m.viewDetail())
	if got > m.height {
		t.Fatalf("tras resize, viewDetail() con banner de IA ocupa %d líneas, excede la altura de la terminal (%d)", got, m.height)
	}
}

// TestViewDetail_NonAIGeneratedFitsHeight es el caso de control: sin banner
// de IA, viewDetail() debe seguir entrando en m.height como antes.
func TestViewDetail_NonAIGeneratedFitsHeight(t *testing.T) {
	m := newTestDetailModel(100, 30)
	m.detailSource = docs.SourceMan

	_, dh := m.detailBodySize()
	m.detailBody.Height = dh
	m.detailBody.SetContent("contenido de ejemplo\nlínea 2\nlínea 3")

	got := lipgloss.Height(m.viewDetail())
	if got > m.height {
		t.Fatalf("viewDetail() sin banner de IA ocupa %d líneas, excede la altura de la terminal (%d)", got, m.height)
	}
}

// TestViewDetail_AIGeneratedBannerVisible cubre el requisito de que el
// aviso de IA se muestre siempre (banner prominente, no el footer chico de
// detailWarning) cuando la fuente es ai_generated.
func TestViewDetail_AIGeneratedBannerVisible(t *testing.T) {
	m := newTestDetailModel(100, 30)
	m.detailSource = docs.SourceAIGenerated

	_, dh := m.detailBodySize()
	m.detailBody.Height = dh
	m.detailBody.SetContent("contenido de ejemplo")

	view := m.viewDetail()
	if !strings.Contains(view, "Documentación generada por IA") {
		t.Fatal("viewDetail() con fuente ai_generated debería mostrar el aviso prominente")
	}
}

// TestViewDetail_NoBannerWhenLoading verifica que, mientras carga, no se
// muestre el banner de IA con una fuente aún desactualizada de la
// herramienta anterior (detailSource no se resetea en openDetail).
func TestViewDetail_NoBannerWhenLoading(t *testing.T) {
	m := newTestDetailModel(100, 30)
	m.detailSource = docs.SourceAIGenerated // fuente "vieja" de otra herramienta
	m.loadingDoc = true

	view := m.viewDetail()
	if strings.Contains(view, "Documentación generada por IA") {
		t.Fatal("viewDetail() no debería mostrar el banner de IA mientras carga")
	}
}
