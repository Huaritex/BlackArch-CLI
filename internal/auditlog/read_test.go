package auditlog

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReadReturnsVerifiedLinesAndRejectsTampering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, p, 3)
	rep, raw, err := Read(p)
	if err != nil || rep.Entries != 3 || len(raw) != 3 || !strings.Contains(string(raw[1]), `"n":2`) {
		t.Fatalf("rep=%+v lines=%d err=%v", rep, len(raw), err)
	}
	ls := lines(t, p)
	ls[1] = strings.Replace(ls[1], `"n":2`, `"n":9`, 1)
	put(t, p, ls)
	if _, got, err := Read(p); err == nil || got != nil {
		t.Fatalf("una cadena alterada no debe devolver líneas: %v", err)
	}
}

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
	// Una cadena reescrita entera es íntegra por sí misma; solo el ancla la
	// delata.
	forged := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, forged, anchor.Entries)
	write(t, forged, 2)
	lsf := lines(t, forged)
	lsf[0] = strings.Replace(lsf[0], `"n":1`, `"n":7`, 1)
	rechain(t, forged, lsf)
	if _, err := Verify(forged, Options{}); err != nil {
		t.Fatalf("la cadena falsificada debe ser coherente: %v", err)
	}
	if _, err := CheckAnchor(forged, anchor.Entries, anchor.Head); err == nil || !strings.Contains(err.Error(), "reescrito") {
		t.Fatalf("cadena reescrita debe fallar por el ancla: %v", err)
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

// rechain reescribe los prev para que la cadena vuelva a ser coherente, como
// haría un atacante con acceso de escritura.
func rechain(t *testing.T, p string, ls []string) {
	t.Helper()
	prev := Genesis
	for i, line := range ls {
		at := strings.Index(line, `"prev":"`) + len(`"prev":"`)
		ls[i] = line[:at] + prev + line[at+len(prev):]
		prev = sum([]byte(ls[i]))
	}
	put(t, p, ls)
}
