package engagement

import (
	"strings"
	"testing"
)

// FuzzParseScope: JSON arbitrario de operador y de archivo almacenado nunca
// provoca panic; lo aceptado es coherente con Validate y ParseScope rechaza
// allow_large_scope.
func FuzzParseScope(f *testing.F) {
	f.Add(`{"version":1,"targets":["192.0.2.0/24"]}`)
	f.Add(`{"version":1,"targets":["192.0.2.1"],"exclude":["192.0.2.9"]}`)
	f.Add(`{"version":1,"targets":["10.0.0.0/8"],"allow_large_scope":true}`)
	f.Add(`{"version":1,"targets":["2001:db8::/112"]}{"x":1}`)
	f.Add(`{"version":1,"version":2,"targets":["1.1.1.1"]}`)
	f.Add(`{"version":1,"targets":["example.com","::ffff:1.2.3.4","fe80::1%eth0"]}`)
	f.Add(`[`)
	f.Fuzz(func(t *testing.T, doc string) {
		scope, err := ParseScope(strings.NewReader(doc))
		if err == nil {
			if scope.AllowLargeScope {
				t.Fatalf("ParseScope aceptó allow_large_scope: %q", doc)
			}
			if scope.Version != 1 || len(scope.Targets) == 0 {
				t.Fatalf("scope aceptado incoherente: %+v", scope)
			}
			for _, target := range scope.Targets {
				if _, perr := prefix(target); perr != nil {
					t.Fatalf("objetivo aceptado pero inválido %q: %v", target, perr)
				}
			}
			// Allows nunca debe entrar en pánico y debe fallar cerrado ante basura.
			_ = scope.Allows("192.0.2.1")
			_ = scope.Allows(doc)
		}
		stored, storedErr := parseScope(strings.NewReader(doc), true)
		if storedErr == nil {
			if verr := stored.Validate(); verr != nil {
				t.Fatalf("parseScope almacenado aceptó un scope que no valida: %v", verr)
			}
		}
		if err == nil && !scope.AllowLargeScope && storedErr != nil {
			// Aceptado como entrada pero rechazado como almacenado solo puede ser por tamaño.
			if verr := scope.Validate(); verr == nil {
				t.Fatalf("incoherencia entre entrada y almacenado: %v", storedErr)
			}
		}
	})
}
