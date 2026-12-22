package evidencebundle

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func zipOf(t testing.TB, files map[string]string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// FuzzVerifyWith: un ZIP arbitrario nunca provoca panic ni escribe fuera del
// archivo temporal (VerifyWith solo lee; no extrae a disco).
func FuzzVerifyWith(f *testing.F) {
	f.Add(zipOf(f, map[string]string{"manifest.json": `{"schema":1,"scope":{"version":1,"targets":["127.0.0.1"]},"items":[]}`}))
	f.Add(zipOf(f, map[string]string{"manifest.json": `{"schema":1,"scope":{"version":1,"targets":["127.0.0.1"]},"items":[],"audit":{"entries":1,"head":"x"}}`, "manifest.sig": `{}`}))
	f.Add(zipOf(f, map[string]string{"../evil": "x", "manifest.json": `{}`}))
	f.Add(zipOf(f, map[string]string{"manifest.json": `{"schema":1,"scope":{"version":1,"targets":["127.0.0.1"]},"items":[{"kind":"nmap","path":"x","sha256":"zz"}]}`}))
	f.Add([]byte("PK\x03\x04"))
	f.Add([]byte{})
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		path := filepath.Join(dir, "bundle.zip")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = VerifyWith(context.Background(), path, Options{})
		_, _ = VerifyWith(context.Background(), path, Options{RequireSignature: true})
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("VerifyWith dejó archivos en disco: %d entradas", len(entries))
		}
	})
}
