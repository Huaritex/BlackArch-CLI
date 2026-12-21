package docs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/huaritex/blackarch-cli/internal/store"
)

const osc = "\x1b]52;c;ZXZpbA==\x07"

func noTerminalSeq(t *testing.T, label, s string) {
	t.Helper()
	if strings.ContainsRune(s, 0x1b) || strings.Contains(s, "]52;") {
		t.Errorf("%s contiene secuencia de terminal: %q", label, s)
	}
}

func TestResolve_ReadmeTerminalSequencesStripped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("# Titulo" + osc + "\n\x1b[2Jtexto\x1b]8;;http://evil\x07link\x1b]8;;\x07\n"))
	}))
	defer srv.Close()
	r := &Resolver{
		LookPath:          func(string) (string, error) { return "", errors.New("no") },
		RunCommand:        func(context.Context, string, ...string) (string, error) { return "", errors.New("no") },
		RawContentBaseURL: srv.URL,
		HTTPClient:        srv.Client(),
	}
	got, err := r.Resolve(context.Background(), store.Tool{Name: "x", Homepage: "https://github.com/o/r"})
	if err != nil || got.Source != SourceReadme {
		t.Fatalf("%+v err=%v", got, err)
	}
	noTerminalSeq(t, "readme", got.Content)
	if !strings.Contains(got.Content, "Titulo") || !strings.Contains(got.Content, "texto") {
		t.Errorf("se perdió el texto legítimo: %q", got.Content)
	}
}

func TestResolve_ManAndFallbackAndAIStripped(t *testing.T) {
	r := &Resolver{
		LookPath:   func(string) (string, error) { return "/usr/bin/x", nil },
		RunCommand: func(context.Context, string, ...string) (string, error) { return "NAME\n" + osc + "x\n", nil },
	}
	got, _ := r.Resolve(context.Background(), store.Tool{Name: "x"})
	noTerminalSeq(t, "man", got.Content)

	r.MetadataOnly = true
	got, _ = r.Resolve(context.Background(), store.Tool{Name: "x", Description: "d" + osc})
	noTerminalSeq(t, "fallback", got.Content)

	noTerminalSeq(t, "ai", newAIGeneratedResult("doc"+osc).Content)
}

func TestResolveLocal_PacmanInfoStripped(t *testing.T) {
	qi := "Name            : nmap\nVersion         : 1" + osc + "\nDescription     : desc" + osc + "\nURL             : https://nmap.org\n"
	r := &Resolver{
		LookPath:   func(string) (string, error) { return "", errors.New("no") },
		RunCommand: fakePacman(qi, "", ""),
	}
	got, err := r.ResolveLocal(context.Background(), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	noTerminalSeq(t, "version", got.Tool.Version)
	noTerminalSeq(t, "description", got.Tool.Description)
	noTerminalSeq(t, "fallback", got.Doc.Content)
}

func TestResolveLocal_PacmanMissingIsNotCatalogMessage(t *testing.T) {
	r := &Resolver{
		LookPath: func(string) (string, error) { return "", errors.New("no") },
		RunCommand: func(_ context.Context, name string, _ ...string) (string, error) {
			if name == "pacman" {
				return "", fmt.Errorf("fork/exec: %w", exec.ErrNotFound)
			}
			return "", errors.New("No manual entry")
		},
	}
	_, err := r.ResolveLocal(context.Background(), "nmap")
	if !errors.Is(err, ErrUnknownTool) || !errors.Is(err, ErrPacmanUnavailable) || !strings.Contains(err.Error(), "pacman") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveLocal_RealPacmanFailureIsNotUnknownTool(t *testing.T) {
	r := &Resolver{
		LookPath: func(string) (string, error) { return "", errors.New("no") },
		RunCommand: func(_ context.Context, name string, _ ...string) (string, error) {
			if name == "pacman" {
				return "error: failed to init transaction (unable to lock database)\n", errors.New("exit status 1")
			}
			return "", errors.New("No manual entry")
		},
	}
	_, err := r.ResolveLocal(context.Background(), "nmap")
	if err == nil || errors.Is(err, ErrUnknownTool) || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveLocal_CanceledContextPropagates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &Resolver{
		LookPath: func(string) (string, error) { return "", errors.New("no") },
		RunCommand: func(ctx context.Context, _ string, _ ...string) (string, error) {
			return "", ctx.Err()
		},
	}
	_, err := r.ResolveLocal(ctx, "nmap")
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnknownTool) {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveLocal_PartialPacmanFailureWarnsButResolves(t *testing.T) {
	r := &Resolver{
		LookPath: func(string) (string, error) { return "/usr/bin/foo", nil },
		RunCommand: func(_ context.Context, name string, _ ...string) (string, error) {
			if name == "pacman" {
				return "boom", errors.New("exit status 2")
			}
			return "", errors.New("No manual entry")
		},
	}
	got, err := r.ResolveLocal(context.Background(), "foo")
	if err != nil || got.Origin != OriginPATH || len(got.Warnings) == 0 {
		t.Fatalf("%+v err=%v", got, err)
	}
}

func TestResolveLocal_AllowExecSkipsUninstalledRepoPackage(t *testing.T) {
	var helpCalls int
	si := "Name            : foo\nVersion         : 1\nDescription     : d\nRepository      : extra\n"
	r := &Resolver{
		AllowExec: true,
		LookPath:  func(string) (string, error) { return "", errors.New("no") },
		RunCommand: func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "foo" {
				helpCalls++
				return "usage", nil
			}
			return fakePacman("", si, "")(ctx, name, args...)
		},
	}
	got, err := r.ResolveLocal(context.Background(), "foo")
	if err != nil || got.Origin != OriginArchRepos || helpCalls != 0 {
		t.Fatalf("%+v err=%v helpCalls=%d", got, err, helpCalls)
	}
}

func TestRunCommand_EnvAllowlistAndOutputLimit(t *testing.T) {
	t.Setenv("OPENROUTER_API_KEY", "sk-secret")
	t.Setenv("LANG", "C")
	out, err := runCommand(context.Background(), "sh", "-c", `printf "%s|%s" "$OPENROUTER_API_KEY" "$LANG"`)
	if err != nil || out != "|C" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	out, err = runCommand(context.Background(), "sh", "-c", `head -c 3000000 /dev/zero | tr '\0' a`)
	if err != nil || len(out) != maxCommandOutput {
		t.Fatalf("len=%d err=%v", len(out), err)
	}
}

func TestRunCommand_WaitDelayBoundsHungChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _ = runCommand(ctx, "sh", "-c", "sleep 30 & echo hi")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("runCommand colgó %v", d)
	}
}
