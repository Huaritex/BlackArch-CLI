package theme

import "testing"

func TestNoColorFollowsNoColorOrg(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	if NoColor() || IsPlain("red") {
		t.Fatal("NO_COLOR vacía no debe desactivar el color")
	}
	if p, _ := Resolve("red"); p == (Palette{}) {
		t.Fatal("con NO_COLOR vacía debe resolverse el tema red")
	}
	t.Setenv("NO_COLOR", "1")
	if !NoColor() || !IsPlain("red") {
		t.Fatal("NO_COLOR=1 debe desactivar el color")
	}
	if p, _ := Resolve("red"); p != (Palette{}) {
		t.Fatal("con NO_COLOR=1 la paleta debe ser plain")
	}
	t.Setenv("NO_COLOR", "")
	if !IsPlain("plain") {
		t.Fatal("el tema plain debe ser plain")
	}
}
