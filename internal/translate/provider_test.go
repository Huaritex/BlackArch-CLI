package translate

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
)

func fakeProvider(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	return dir
}

func TestCLIProvidersUseStdinAndRestrictedArguments(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			dir := fakeProvider(t, provider, "d=${0%/*}\nprintf '%s\\n' \"$@\" > \"$d/args\"\n/bin/cat > \"$d/input\"\npwd > \"$d/cwd\"\nprintf 'hola mundo\\n'\n")
			argsFile := filepath.Join(dir, "args")
			inputFile := filepath.Join(dir, "input")
			cwdFile := filepath.Join(dir, "cwd")
			const prompt = "$(touch escaped); --dangerously-bypass-approvals-and-sandbox"
			tr := &Translator{Provider: provider}
			got, err := tr.Chat(context.Background(), "traducir", prompt)
			if err != nil || got != "hola mundo" {
				t.Fatalf("Chat() = %q, %v", got, err)
			}
			args, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(args), prompt) || strings.Contains(string(args), "--yolo") {
				t.Fatalf("unsafe argv: %s", args)
			}
			if provider == "claude" && !strings.Contains(string(args), "--tools\n\n") {
				t.Fatalf("Claude tools not disabled: %s", args)
			}
			if provider == "claude" && (!strings.Contains(string(args), "--safe-mode") || !strings.Contains(string(args), `{"disableAllHooks":true}`)) {
				t.Fatalf("Claude customization restrictions missing: %s", args)
			}
			if provider == "codex" && (!strings.Contains(string(args), "features.shell_tool=false") || !strings.Contains(string(args), "read-only")) {
				t.Fatalf("Codex restrictions missing: %s", args)
			}
			if provider == "codex" {
				for _, restriction := range []string{"features.plugins=false", "skills.bundled.enabled=false", "skills.include_instructions=false"} {
					if !strings.Contains(string(args), restriction) {
						t.Fatalf("missing %s: %s", restriction, args)
					}
				}
			}
			input, err := os.ReadFile(inputFile)
			if err != nil {
				t.Fatal(err)
			}
			var message map[string]string
			if err := json.Unmarshal(input, &message); err != nil || message["input"] != prompt || message["instruction"] != "traducir" {
				t.Fatalf("stdin = %s (%v)", input, err)
			}
			cwd, err := os.ReadFile(cwdFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(strings.TrimSpace(string(cwd))); !os.IsNotExist(err) {
				t.Fatalf("private provider directory not cleaned: %s, %v", cwd, err)
			}
		})
	}
}

func TestCLIProviderCancellationAndFailures(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		fakeProvider(t, "claude", "exec /bin/sleep 30\n")
		tr := &Translator{Provider: "claude", Timeout: 20 * time.Millisecond}
		_, err := tr.Chat(context.Background(), "system", "user")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Chat error = %v", err)
		}
	})
	t.Run("exit error omits diagnostics", func(t *testing.T) {
		fakeProvider(t, "claude", "printf 'SECRET_TOKEN' >&2\nexit 7\n")
		_, err := (&Translator{Provider: "claude"}).Chat(context.Background(), "system", "user")
		if err == nil || strings.Contains(err.Error(), "SECRET_TOKEN") {
			t.Fatalf("Chat error = %v", err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		fakeProvider(t, "claude", "exit 0\n")
		_, err := (&Translator{Provider: "claude"}).Chat(context.Background(), "system", "user")
		if err == nil {
			t.Fatal("empty response accepted")
		}
	})
	t.Run("missing executable", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, err := (&Translator{Provider: "codex"}).Chat(context.Background(), "system", "user")
		if err == nil {
			t.Fatal("missing codex accepted")
		}
	})
}

func TestProviderSelection(t *testing.T) {
	t.Setenv("BLACKARCH_AI_PROVIDER", "")
	t.Setenv("OPENROUTER_API_KEY", "")
	tr := &Translator{}
	got, err := tr.resolveProvider()
	if err != nil || got != "openrouter" {
		t.Fatalf("default provider = %q, %v", got, err)
	}
	fakeProvider(t, "codex", "exit 0\n")
	t.Setenv("BLACKARCH_AI_PROVIDER", "auto")
	got, err = tr.resolveProvider()
	if err != nil || got != "codex" {
		t.Fatalf("auto provider = %q, %v", got, err)
	}
	t.Setenv("OPENROUTER_API_KEY", "test-key")
	t.Setenv("OPENROUTER_MODEL", "test/model")
	got, err = tr.resolveProvider()
	if err != nil || got != "openrouter" {
		t.Fatalf("auto with key = %q, %v", got, err)
	}
	tr.Provider = "claude; touch /tmp/escaped"
	if _, err := tr.resolveProvider(); err == nil {
		t.Fatal("arbitrary provider accepted")
	}
}

func TestCLITranslateWithoutDB(t *testing.T) {
	fakeProvider(t, "claude", "printf 'hola mundo'\n")
	got, err := (&Translator{Provider: "claude"}).Translate(context.Background(), "hello world", "es")
	if err != nil || got != "hola mundo" {
		t.Fatalf("Translate() = %q, %v", got, err)
	}
}

func TestCLIGenerateUsesSelectedProviderWithoutOpenRouterKey(t *testing.T) {
	t.Setenv("OPENROUTER_API_KEY", "")
	fakeProvider(t, "codex", `printf '%s' '{"manual":"Manual verificado","example":"nmap --help"}'`+"\n")
	got, err := (&Translator{Provider: "codex"}).GenerateDoc(context.Background(), store.Tool{Name: "nmap"})
	if err != nil || got.Manual != "Manual verificado" || got.Example != "nmap --help" {
		t.Fatalf("GenerateDoc() = %+v, %v", got, err)
	}
}

func TestBoundedProviderOutputAndPrompt(t *testing.T) {
	var output cappedOutput
	input := []byte(strings.Repeat("x", maxProviderBytes+1))
	if n, err := output.Write(input); err != nil || n != len(input) || output.Len() != maxProviderBytes || !output.exceeded {
		t.Fatalf("bounded output = %d, %v, length %d, exceeded %t", n, err, output.Len(), output.exceeded)
	}
	if _, err := (&Translator{}).Chat(context.Background(), "system", string(input)); err == nil {
		t.Fatal("oversized prompt accepted")
	}
}

func TestOpenRouterErrorsDoNotExposeResponseBodies(t *testing.T) {
	const secret = "SECRET_TOKEN_123"
	for _, test := range []struct {
		name   string
		status int
		body   string
	}{
		{"unauthorized", http.StatusUnauthorized, secret + "\x1b[31m"},
		{"retryable", http.StatusServiceUnavailable, secret + "\x1b[31m"},
		{"provider error", http.StatusOK, `{"error":{"message":"` + secret + `\u001b[31m"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			tr := &Translator{Provider: "openrouter", BaseURL: server.URL, HTTPClient: server.Client()}
			_, _, err := tr.doRequest(context.Background(), "test-key", []byte(`{}`))
			if err == nil || strings.Contains(err.Error(), secret) || strings.ContainsRune(err.Error(), '\x1b') {
				t.Fatalf("provider diagnostics leaked: %v", err)
			}
		})
	}
}

func TestCLIProviderDoesNotInheritSecrets(t *testing.T) {
	dir := fakeProvider(t, "claude", "printf '%s' \"$OPENROUTER_API_KEY|$GITHUB_TOKEN|$ANTHROPIC_API_KEY\" > \"${0%/*}/env\"\n/bin/cat >/dev/null\nprintf 'ok\\n'\n")
	t.Setenv("OPENROUTER_API_KEY", "sk-or-secret")
	t.Setenv("GITHUB_TOKEN", "ghp-secret")
	t.Setenv("ANTHROPIC_API_KEY", "own-key")
	if _, err := (&Translator{Provider: "claude"}).Chat(context.Background(), "x", "y"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "env"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "||own-key" {
		t.Fatalf("entorno del hijo = %q, quiero solo la clave del propio proveedor", got)
	}
}
