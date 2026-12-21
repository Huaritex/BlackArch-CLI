package translate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const maxProviderBytes = 2 << 20

func (t *Translator) resolveProvider() (string, error) {
	provider := t.Provider
	if provider == "" {
		provider = os.Getenv("BLACKARCH_AI_PROVIDER")
	}
	if provider == "" {
		provider = "openrouter"
	}
	if provider == "auto" {
		if t.APIKey != "" || os.Getenv("OPENROUTER_API_KEY") != "" {
			return "openrouter", nil
		}
		for _, name := range []string{"claude", "codex"} {
			if _, err := exec.LookPath(name); err == nil {
				return name, nil
			}
		}
		return "", fmt.Errorf("translate: auto no encontró OPENROUTER_API_KEY, claude ni codex")
	}
	switch provider {
	case "openrouter", "claude", "codex":
		return provider, nil
	default:
		return "", fmt.Errorf("translate: proveedor %q inválido; usar openrouter, claude, codex o auto", provider)
	}
}

// Fixed arguments only. The complete prompt goes through stdin, never argv.
// Provider CLIs run outside the project with personal customizations restricted.
// Managed policies still apply in each provider; these flags are not an OS
// isolation boundary. Versions lacking these flags fail without a fallback.
func cliArgs(provider string) []string {
	if provider == "claude" {
		return []string{"-p", "--output-format", "text", "--safe-mode", "--settings", `{"disableAllHooks":true}`, "--tools", "", "--disallowedTools", "mcp__*", "--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`, "--setting-sources", "", "--no-session-persistence"}
	}
	return []string{"-a", "never", "exec", "--ignore-user-config", "--sandbox", "read-only", "--ephemeral", "--skip-git-repo-check", "--color", "never",
		"-c", "features.shell_tool=false", "-c", "features.apps=false", "-c", "features.hooks=false", "-c", "features.multi_agent=false", "-c", "features.remote_plugin=false", "-c", "features.plugins=false", "-c", "skills.bundled.enabled=false", "-c", "skills.include_instructions=false", "-c", `web_search="disabled"`, "-"}
}

func callCLI(ctx context.Context, provider, systemPrompt, userPrompt string) (string, error) {
	path, err := exec.LookPath(provider)
	if err != nil {
		return "", fmt.Errorf("translate: %s no está disponible en PATH: %w", provider, err)
	}
	dir, err := os.MkdirTemp("", "blackarch-ai-*")
	if err != nil {
		return "", fmt.Errorf("translate: preparar directorio privado: %w", err)
	}
	defer os.RemoveAll(dir)

	prompt, err := json.Marshal(struct {
		Instruction string `json:"instruction"`
		Input       string `json:"input"`
	}{systemPrompt, userPrompt})
	if err != nil {
		return "", fmt.Errorf("translate: preparar prompt: %w", err)
	}
	command := exec.CommandContext(ctx, path, cliArgs(provider)...)
	command.Dir = dir
	command.Stdin = bytes.NewReader(prompt)
	command.WaitDelay = time.Second
	var output cappedOutput
	command.Stdout = &output
	// Provider diagnostics may contain prompts or credentials. Return only the
	// process error; never copy stderr into a CLI error or report.
	command.Stderr = nil
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("translate: %s: %w", provider, ctx.Err())
		}
		return "", fmt.Errorf("translate: %s falló: %w", provider, err)
	}
	if output.exceeded {
		return "", fmt.Errorf("translate: respuesta de %s supera el límite de %d bytes", provider, maxProviderBytes)
	}
	result := strings.TrimSpace(output.String())
	if result == "" {
		return "", fmt.Errorf("translate: %s devolvió una respuesta vacía", provider)
	}
	return result, nil
}

type cappedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (w *cappedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxProviderBytes - w.Len()
	if n > remaining {
		w.exceeded = true
		p = p[:remaining]
	}
	_, _ = w.Buffer.Write(p)
	return n, nil
}
