package translate

import (
	"strings"
	"testing"
)

func TestProviderEnvAllowlist(t *testing.T) {
	env := []string{
		"PATH=/bin", "HOME=/h", "LC_ALL=C", "XDG_CONFIG_HOME=/c",
		"ANTHROPIC_API_KEY=a", "OPENAI_API_KEY=o", "OPENROUTER_API_KEY=r",
		"GITHUB_TOKEN=g", "AWS_SECRET_ACCESS_KEY=s", "BLACKARCH_AI_PROVIDER=claude", "BROKEN",
	}
	join := func(p string) string { return strings.Join(providerEnv(env, p), " ") }
	c := join("claude")
	for _, want := range []string{"PATH=/bin", "HOME=/h", "LC_ALL=C", "XDG_CONFIG_HOME=/c", "ANTHROPIC_API_KEY=a"} {
		if !strings.Contains(c, want) {
			t.Errorf("claude: falta %s en %q", want, c)
		}
	}
	for _, bad := range []string{"OPENAI", "OPENROUTER", "GITHUB", "AWS", "BLACKARCH", "BROKEN"} {
		if strings.Contains(c, bad) {
			t.Errorf("claude: filtró %s en %q", bad, c)
		}
	}
	x := join("codex")
	if !strings.Contains(x, "OPENAI_API_KEY=o") || strings.Contains(x, "ANTHROPIC") {
		t.Errorf("codex: %q", x)
	}
}
