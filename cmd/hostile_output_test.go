package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// hostilePayload intenta cambiar el título, borrar la pantalla, usar un CSI de
// un byte (C1) e invertir la dirección del texto.
const hostilePayload = "\x1b]0;PWNED\x07\x1b[2J\u009b31m\u202etxt"

func assertTerminalSafe(t *testing.T, label, out string) {
	t.Helper()
	for _, r := range out {
		if r == 0x1b || r == 0x07 || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			t.Fatalf("%s: la salida contiene %U: %q", label, r, out)
		}
	}
}

// fakeClaude instala un proveedor que ignora el prompt y responde reply.
func fakeClaude(t *testing.T, reply string) {
	t.Helper()
	dir := t.TempDir()
	answer := filepath.Join(dir, "reply")
	if err := os.WriteFile(answer, []byte(reply), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n/bin/cat > /dev/null\n/bin/cat '" + answer + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("BLACKARCH_AI_PROVIDER", "claude")
}

func seedHostileCatalog(t *testing.T) {
	t.Helper()
	seedCatalog(t)
	db, err := openOrCreateDB(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Se escribe directo en la base: la salida no puede depender del saneo al importar.
	evil := store.Tool{Name: "zz-evil", Description: "network scanner " + hostilePayload, Category: "scanner" + hostilePayload, Version: "1"}
	if err := db.UpsertTools(context.Background(), []store.Tool{evil}); err != nil {
		t.Fatal(err)
	}
}

func TestHostileTextNeverReachesTerminal(t *testing.T) {
	seedHostileCatalog(t)
	reason, err := json.Marshal("sirve " + hostilePayload)
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]struct {
		reply string
		run   func(*cobra.Command) error
		stdin string
	}{
		"search":    {run: func(c *cobra.Command) error { return runSearch(c, []string{"scanner"}) }},
		"ask":       {reply: `[{"name":"zz-evil","reason":` + string(reason) + `}]`, run: func(c *cobra.Command) error { return runAsk(c, []string{"network scanner"}) }},
		"translate": {reply: "hola " + hostilePayload, stdin: "hello", run: func(c *cobra.Command) error { return runTranslateInput(c, nil) }},
	}
	for name, command := range commands {
		for _, asJSON := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				if command.reply != "" {
					fakeClaude(t, command.reply)
				}
				jsonOutput = asJSON
				t.Cleanup(func() { jsonOutput = false })
				c, out := commandIO(command.stdin)
				errOut := &bytes.Buffer{}
				c.SetErr(errOut)
				c.Flags().String("lang", "es", "")
				if err := command.run(c); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), "zz-evil") && !strings.Contains(out.String(), "hola") {
					t.Fatalf("la prueba no ejercitó la salida: %q", out.String())
				}
				assertTerminalSafe(t, name+" stdout", out.String())
				assertTerminalSafe(t, name+" stderr", errOut.String())
			})
		}
	}
}
