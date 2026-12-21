package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestBrowseHelpShowsQuickstart(t *testing.T) {
	model := Model{mode: modeBrowse, width: 60, height: 32}
	open, _ := model.handleBrowseKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	help := open.(Model)
	if help.mode != modeHelp || !strings.Contains(help.viewHelp(), "blackarch-cli quickstart") {
		t.Fatal("la ayuda del explorador debe mostrar la guía de primer uso")
	}

	closed, _ := help.handleHelpKey(tea.KeyMsg{Type: tea.KeyEsc})
	if closed.(Model).mode != modeBrowse {
		t.Fatal("esc debe volver al explorador")
	}
}
