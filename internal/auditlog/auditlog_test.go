package auditlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ev struct {
	Status string `json:"status"`
	N      int    `json:"n,omitempty"`
}

func write(t *testing.T, path string, n int) {
	t.Helper()
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		if err := l.Append(ev{"s", i}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestChainVerifiesAndContinuesAcrossOpens(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	write(t, p, 2)
	rep, err := Verify(p, Options{})
	if err != nil || rep.Entries != 5 || rep.Chained != 5 || rep.Legacy != 0 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	if _, err := Verify(p, Options{ExpectEntries: 5, ExpectHead: rep.Head}); err != nil {
		t.Fatal(err)
	}
}

func lines(t *testing.T, p string) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}
func put(t *testing.T, p string, ls []string) {
	if err := os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	cases := map[string]func([]string) []string{
		"editar":    func(l []string) []string { l[1] = strings.Replace(l[1], `"n":2`, `"n":9`, 1); return l },
		"borrar":    func(l []string) []string { return append(l[:1:1], l[2:]...) },
		"reordenar": func(l []string) []string { l[1], l[2] = l[2], l[1]; return l },
		"insertar":  func(l []string) []string { return append(l[:2:2], append([]string{`{"status":"x"}`}, l[2:]...)...) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "audit.jsonl")
			write(t, p, 4)
			put(t, p, mutate(lines(t, p)))
			if _, err := Verify(p, Options{}); err == nil {
				t.Fatal("la alteración debía detectarse")
			}
			if _, err := Open(p); err == nil {
				t.Fatal("Open no debe continuar una cadena rota")
			}
		})
	}
}

func TestTruncationNeedsAnchor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 4)
	full, _ := Verify(p, Options{})
	put(t, p, lines(t, p)[:3])
	if _, err := Verify(p, Options{}); err != nil {
		t.Fatalf("limitación documentada: el truncado de cola solo con ancla: %v", err)
	}
	if _, err := Verify(p, Options{ExpectEntries: 4}); err == nil {
		t.Fatal("ExpectEntries debe detectar truncado")
	}
	if _, err := Verify(p, Options{ExpectHead: full.Head}); err == nil {
		t.Fatal("ExpectHead debe detectar truncado")
	}
}

func TestLegacyLinesThenChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	put(t, p, []string{`{"status":"old1"}`, `{"status":"old2"}`})
	write(t, p, 2)
	rep, err := Verify(p, Options{})
	if err != nil || rep.Legacy != 2 || rep.Chained != 2 || rep.Entries != 4 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
	// una línea sin seq dentro de la cadena es una inserción
	ls := lines(t, p)
	put(t, p, append(ls, `{"status":"fake"}`))
	if _, err := Verify(p, Options{}); err == nil {
		t.Fatal("línea sin seq tras la cadena debe fallar")
	}
}

func TestTornLastLineRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 2)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
	_, _ = f.WriteString(`{"seq":3`)
	f.Close()
	if _, err := Verify(p, Options{}); err == nil {
		t.Fatal("línea sin salto final debe fallar")
	}
}

func TestMissingFileAndRejectedPayload(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	if rep, err := Verify(p, Options{}); err != nil || rep.Entries != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := Verify(p, Options{ExpectEntries: 1}); err == nil {
		t.Fatal("se esperaban entradas")
	}
	l, _ := Open(p)
	defer l.Close()
	if err := l.Append(map[string]any{"seq": 9}); err == nil {
		t.Fatal("payload con seq debe rechazarse")
	}
	if err := l.Append("no objeto"); err == nil {
		t.Fatal("payload no objeto debe rechazarse")
	}
}
