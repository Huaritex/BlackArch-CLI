package auditlog

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReadReturnsVerifiedLinesAndRejectsTampering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	rep, lines, err := Read(p)
	if err != nil || rep.Entries != 3 || len(lines) != 3 || !strings.Contains(string(lines[1]), `"n":2`) {
		t.Fatalf("rep=%+v lines=%d err=%v", rep, len(lines), err)
	}
	ls := lines2(t, p)
	ls[1] = strings.Replace(ls[1], `"n":2`, `"n":9`, 1)
	put(t, p, ls)
	if _, got, err := Read(p); err == nil || got != nil {
		t.Fatalf("una cadena alterada no debe devolver líneas: %v", err)
	}
}

func lines2(t *testing.T, p string) []string { return lines(t, p) }

func TestCheckAnchor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	anchor, err := Verify(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// El registro puede crecer tras el ancla.
	write(t, p, 2)
	rep, err := CheckAnchor(p, anchor.Entries, anchor.Head)
	if err != nil || rep.Entries != 5 {
		t.Fatalf("ancla válida rechazada: %+v %v", rep, err)
	}
	if _, err := CheckAnchor(p, anchor.Entries, strings.Repeat("0", 64)); err == nil {
		t.Fatal("huella distinta debe fallar")
	}
	if _, err := CheckAnchor(p, 9, anchor.Head); err == nil || !strings.Contains(err.Error(), "truncado") {
		t.Fatalf("ancla posterior al final = truncado: %v", err)
	}
	if _, err := CheckAnchor(p, 0, ""); err == nil {
		t.Fatal("ancla vacía debe fallar")
	}
	// Reescritura coherente de la cadena (misma longitud) no coincide con el ancla.
	ls := lines(t, p)
	ls[0] = strings.Replace(ls[0], `"n":1`, `"n":7`, 1)
	put(t, p, ls)
	if _, err := CheckAnchor(p, anchor.Entries, anchor.Head); err == nil {
		t.Fatal("registro alterado debe fallar")
	}
}

func TestAppendReservedKeysOnlyAtTopLevel(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, bad := range []map[string]any{{"seq": 1}, {"Seq": 1}, {"PREV": "x"}} {
		if err := l.Append(bad); err == nil {
			t.Errorf("%v debía rechazarse", bad)
		}
	}
	for _, ok := range []map[string]any{{"k": "seq"}, {"k": "prev"}, {"nested": map[string]any{"seq": 1, "prev": 2}}} {
		if err := l.Append(ok); err != nil {
			t.Errorf("%v no debía rechazarse: %v", ok, err)
		}
	}
	if _, err := Verify(p, Options{}); err != nil {
		t.Fatal(err)
	}
}
