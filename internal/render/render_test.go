package render

import (
	"strings"
	"testing"
)

func TestMarkdownRespectsNoColor(t *testing.T) {
	t.Setenv("BLACKARCH_THEME", "")
	t.Setenv("NO_COLOR", "")
	colored, err := Markdown("# Título\n\n**negrita** `code`", 80)
	if err != nil || !strings.Contains(colored, "\x1b[") {
		t.Fatalf("sin NO_COLOR se esperaba ANSI: %q %v", colored, err)
	}
	t.Setenv("NO_COLOR", "1")
	plain, err := Markdown("# Título\n\n**negrita** `code`", 80)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("con NO_COLOR no debe haber ANSI: %q", plain)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("BLACKARCH_THEME", "plain")
	if out, _ := Markdown("# T", 80); strings.Contains(out, "\x1b") {
		t.Fatalf("tema plain: %q", out)
	}
}

func TestSetPlainForcesNoColor(t *testing.T) {
	t.Setenv("BLACKARCH_THEME", "")
	t.Setenv("NO_COLOR", "")
	SetPlain(true)
	t.Cleanup(func() { SetPlain(false) })
	if out, _ := Markdown("# T\n\n**x**", 80); strings.Contains(out, "\x1b") {
		t.Fatalf("SetPlain(true) debe quitar el ANSI: %q", out)
	}
}
