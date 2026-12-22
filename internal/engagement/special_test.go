package engagement

import (
	"strings"
	"testing"
	"time"
)

func TestSpecialRangesAreRejected(t *testing.T) {
	for _, v := range []string{"224.0.0.1", "239.1.2.0/24", "255.255.255.255/32", "240.0.0.1", "0.0.0.0", "0.1.0.0/16", "169.254.169.254", "169.254.0.0/16", "::", "ff02::1", "fe80::1"} {
		if err := (Scope{Version: 1, Targets: []string{v}}).Validate(); err == nil {
			t.Errorf("%s aceptado sin permiso explícito", v)
		}
	}
}

func TestSpecialRangesOverrideAndLargeScope(t *testing.T) {
	allowed := Scope{Version: 1, Targets: []string{"169.254.169.254"}, AllowSpecialRanges: true}
	if err := allowed.Allows("169.254.169.254"); err != nil {
		t.Fatal(err)
	}
	// Un alcance amplio no abre multicast ni link-local como objetivo.
	wide := Scope{Version: 1, Targets: []string{"0.0.0.0/0"}, AllowLargeScope: true}
	if err := wide.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := wide.Allows("224.0.0.1"); err == nil {
		t.Fatal("multicast alcanzado a través de un alcance amplio")
	}
	// Las exclusiones solo estrechan: pueden nombrar rangos especiales.
	narrowing := Scope{Version: 1, Targets: []string{"192.0.2.0/24"}, Exclude: []string{"224.0.0.0/4"}}
	if err := narrowing.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseScope(strings.NewReader(`{"version":1,"targets":["192.0.2.1"],"allow_special_ranges":true}`)); err == nil {
		t.Fatal("el archivo de entrada no puede traer allow_special_ranges")
	}
}

func TestAuthorizationWindow(t *testing.T) {
	scope, err := ParseScope(strings.NewReader(`{"version":1,"targets":["192.0.2.1"],"not_before":"2030-01-01T00:00:00Z","not_after":"2030-01-02T00:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	for value, inside := range map[string]bool{"2029-12-31T23:59:59Z": false, "2030-01-01T00:00:00Z": true, "2030-01-01T23:59:59Z": true, "2030-01-02T00:00:00Z": false} {
		at, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		if got := scope.CheckWindow(at) == nil; got != inside {
			t.Errorf("%s: dentro=%v", value, got)
		}
	}
	for _, doc := range []string{
		`{"version":1,"targets":["192.0.2.1"],"not_after":null}`,
		`{"version":1,"targets":["192.0.2.1"],"not_after":""}`,
		`{"version":1,"targets":["192.0.2.1"],"not_after":"2030-01-01"}`,
		`{"version":1,"targets":["192.0.2.1"],"not_before":"2030-01-02T00:00:00Z","not_after":"2030-01-01T00:00:00Z"}`,
	} {
		if _, err := ParseScope(strings.NewReader(doc)); err == nil {
			t.Errorf("aceptado: %s", doc)
		}
	}
}

// Un objetivo más ancho que un rango especial tampoco puede abarcarlo.
func TestTargetOverlappingSpecialRangeIsRejected(t *testing.T) {
	wide := Scope{Version: 1, Targets: []string{"0.0.0.0/0", "::/0"}, AllowLargeScope: true}
	for _, target := range []string{"0.0.0.0/0", "224.0.0.0/3", "169.0.0.0/8", "::/0", "fe00::/8"} {
		if err := wide.Allows(target); err == nil {
			t.Errorf("%s: abarca un rango especial y se aceptó", target)
		}
	}
	for _, target := range []string{"192.0.2.0/24", "2001:db8::/112"} {
		if err := wide.Allows(target); err != nil {
			t.Errorf("%s: %v", target, err)
		}
	}
	wide.AllowSpecialRanges = true
	if err := wide.Allows("224.0.0.0/3"); err != nil {
		t.Errorf("con permiso explícito: %v", err)
	}
}
