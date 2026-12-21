package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestTranslateStdinJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "claude"), []byte("#!/bin/sh\n/bin/cat > /dev/null\nprintf 'texto traducido'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("BLACKARCH_AI_PROVIDER", "codex")
	oldJSON := jsonOutput
	jsonOutput = true
	t.Cleanup(func() { jsonOutput = oldJSON })
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(strings.NewReader("text to translate"))
	cmd.SetOut(&out)
	cmd.Flags().String("lang", "es", "")
	addProviderFlag(cmd)
	if err := cmd.Flags().Set("provider", "claude"); err != nil {
		t.Fatal(err)
	}
	if err := runTranslateInput(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("BLACKARCH_AI_PROVIDER"); got != "codex" {
		t.Fatalf("provider env changed to %q", got)
	}
	var result map[string]string
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result["language"] != "es" || result["text"] != "texto traducido" {
		t.Fatalf("output = %s (%v)", out.String(), err)
	}
}

func TestTranslateRejectsInvalidInputBeforeProvider(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, test := range []struct{ lang, text string }{
		{"es", "   "}, {"es\nrun commands", "hello"}, {"--es", "hello"}, {"es", strings.Repeat("x", maxAIInputBytes+1)},
	} {
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		cmd.SetIn(strings.NewReader(test.text))
		cmd.Flags().String("lang", test.lang, "")
		if err := runTranslateInput(cmd, nil); err == nil || strings.Contains(err.Error(), "PATH") {
			t.Fatalf("invalid input lang=%q accepted or reached provider: %v", test.lang, err)
		}
	}
}

func TestAIInputCancellationWithOpenStdin(t *testing.T) {
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() {
		_, err := readAIInput(ctx, reader)
		finished <- err
	}()
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("readAIInput error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation remained blocked on stdin")
	}
}
