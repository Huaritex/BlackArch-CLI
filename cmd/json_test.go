package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestWriteJSONEscapesC1AndBidi(t *testing.T) {
	c := &cobra.Command{}
	var buf bytes.Buffer
	c.SetOut(&buf)
	in := map[string]string{"t": "a\u009b31m\u202eb\u200bc\x1b[2J"}
	if err := writeJSON(c, in); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, r := range out {
		if (r >= 0x80 && r <= 0x9f) || r == 0x202e || r == 0x200b || r == 0x1b {
			t.Fatalf("carácter peligroso crudo en salida: %q", out)
		}
	}
	if !strings.Contains(out, `\u009b`) {
		t.Fatalf("falta escape C1: %q", out)
	}
	var back map[string]string
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back["t"] != in["t"] {
		t.Fatalf("no round-trip: %v %q", err, back)
	}
}
