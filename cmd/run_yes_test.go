package cmd

import (
	"os"
	"strings"
	"testing"
)

func TestStdinIsTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if stdinIsTerminal(r) {
		t.Fatal("un pipe no es una terminal")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if stdinIsTerminal(null) {
		t.Fatal("/dev/null no es una terminal")
	}
	if !stdinIsTerminal(strings.NewReader("x")) {
		t.Fatal("un lector inyectado se trata como interactivo")
	}
}
