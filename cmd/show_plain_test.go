package cmd

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Meridian #14: ni con pipe, NO_COLOR o --theme plain puede salir un escape.
func TestShowEmitsNoANSIWhenPlain(t *testing.T) {
	for _, tc := range []struct {
		name, noColor, theme string
		terminal             bool
	}{
		{name: "pipe"},
		{name: "NO_COLOR", noColor: "1", terminal: true},
		{name: "tema plain", theme: "plain", terminal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seedCatalog(t)
			t.Setenv("MANPATH", t.TempDir())
			t.Setenv("NO_COLOR", tc.noColor)
			showFakePacman(t, "", "Repository : extra\nName : zz-repo\nDescription : **negrita** y `codigo`")
			showFlags(t)
			jsonOutput, showMetaOnly = false, true

			previousTheme, previousTTY := themeName, stdoutIsTerminal
			// Fuerza a lipgloss a colorear, como haría en una terminal real.
			lipgloss.SetColorProfile(termenv.TrueColor)
			t.Cleanup(func() {
				themeName, stdoutIsTerminal = previousTheme, previousTTY
				lipgloss.SetColorProfile(termenv.Ascii)
			})
			themeName = tc.theme
			stdoutIsTerminal = func(io.Writer) bool { return tc.terminal }

			c, out := commandIO("")
			if err := runShow(c, []string{"zz-repo"}); err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(out.String(), "\x1b"); n != 0 {
				t.Fatalf("%d escapes en %q", n, out.String())
			}
			if !strings.Contains(out.String(), "zz-repo") {
				t.Fatalf("salida vacía: %q", out.String())
			}
		})
	}
}

func TestSpinnerIsSilentOutsideTerminal(t *testing.T) {
	var out bytes.Buffer
	stop := startSpinner(&out, "Sincronizando...")
	time.Sleep(250 * time.Millisecond)
	stop()
	if out.Len() != 0 {
		t.Fatalf("el spinner ensució un pipe: %q", out.String())
	}
}
