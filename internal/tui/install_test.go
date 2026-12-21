package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestConfirmInstallYieldsTerminalWithoutCollectingPassword(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"pacman", "sudo"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	m := newTestPlaybookModel(100, 30)
	m.ctx = context.Background()
	m.mode, m.prevMode, m.installTarget = modeConfirmInstall, modeBrowse, "nmap"
	if strings.Contains(m.viewConfirmInstall(), "Contraseña sudo:") {
		t.Fatal("TUI must not collect a sudo password")
	}
	model, pending := m.handleConfirmInstallKey(tea.KeyMsg{Type: tea.KeyEnter})
	got := model.(Model)
	if pending == nil || got.mode != modeInstall || !got.installRunning {
		t.Fatal("confirmation did not prepare terminal handoff")
	}
	// Creating the command must not execute it; Bubble Tea owns the handoff.
}

func TestStartInstallCmdInvalidNameReturnsError(t *testing.T) {
	cmd := startInstallCmd(context.Background(), []string{"--root=/tmp"})
	result, ok := cmd().(installDoneMsg)
	if !ok || result.err == nil {
		t.Fatal("invalid name reached terminal handoff")
	}
}

func TestConfirmInstallCancelDoesNotPrepareProcess(t *testing.T) {
	m := newTestPlaybookModel(100, 30)
	m.mode, m.prevMode = modeConfirmInstall, modeBrowse
	model, cmd := m.handleConfirmInstallKey(tea.KeyMsg{Type: tea.KeyEsc})
	if model.(Model).mode != modeBrowse || cmd != nil {
		t.Fatal("cancel prepared installation")
	}
}
