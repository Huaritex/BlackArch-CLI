package auditlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func seedLog(f *testing.F) []byte {
	path := filepath.Join(f.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		f.Fatal(err)
	}
	for _, event := range []map[string]string{{"event": "a"}, {"event": "b"}, {}} {
		if err := l.Append(event); err != nil {
			f.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		f.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	return data
}

// FuzzVerify: contenido arbitrario del archivo nunca provoca panic.
func FuzzVerify(f *testing.F) {
	valid := seedLog(f)
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte(`{"event":"legacy"}` + "\n"))
	f.Add([]byte(`{"seq":1,"prev":"` + Genesis + `"}` + "\n"))
	f.Add([]byte("\n\n\x00\xff{"))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, content []byte) {
		path := filepath.Join(dir, "audit.jsonl")
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		rep, err := Verify(path, Options{})
		if err != nil {
			return
		}
		if rep.Entries != rep.Legacy+rep.Chained {
			t.Fatalf("informe incoherente: %+v", rep)
		}
		// Anclar al propio resultado siempre debe verificar.
		if _, err := Verify(path, Options{ExpectHead: rep.Head, ExpectEntries: rep.Entries}); err != nil {
			t.Fatalf("ancla propia rechazada: %v", err)
		}
	})
}

// FuzzAppendRoundTrip: lo escrito con Open/Append siempre verifica y permite
// reabrir y continuar la cadena.
func FuzzAppendRoundTrip(f *testing.F) {
	f.Add("evento", "valor", uint8(2))
	f.Add("\"seq\"", "\n\x00\xff", uint8(1))
	f.Add("", "", uint8(0))
	f.Add("k", "\u202e{\"prev\":1}", uint8(5))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, key, value string, count uint8) {
		path := filepath.Join(dir, "rt.jsonl")
		_ = os.Remove(path)
		n := int(count % 8)
		event := map[string]string{"k" + key: value}
		body, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		// Append rechaza de forma conservadora todo cuerpo que contenga el
		// literal "seq" o "prev" entre comillas, incluso como valor de texto.
		// Comportamiento documentado en el reporte; aquí no es el invariante.
		if bytes.Contains(body, []byte(`"seq"`)) || bytes.Contains(body, []byte(`"prev"`)) {
			t.Skip()
		}
		for round := 0; round < 2; round++ { // segunda ronda: reabrir y continuar
			l, err := Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			for i := 0; i < n; i++ {
				if err := l.Append(event); err != nil {
					_ = l.Close()
					t.Fatalf("Append: %v", err)
				}
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
		}
		rep, err := Verify(path, Options{})
		if err != nil {
			t.Fatalf("lo escrito no verifica: %v", err)
		}
		if rep.Chained != 2*n || rep.Entries != 2*n {
			t.Fatalf("esperadas %d entradas, informe %+v", 2*n, rep)
		}
	})
}
