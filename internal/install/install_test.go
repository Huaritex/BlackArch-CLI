package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fakeExecutable(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestPacmanInteractivePreservesPromptsAndArguments(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "args")
	t.Setenv("INSTALL_ARGS", argsPath)
	fakeExecutable(t, dir, "pacman", "exit 0")
	fakeExecutable(t, dir, "sudo", `printf '%s\n' "$@" > "$INSTALL_ARGS"
printf 'Confirmar transacción: '
/bin/cat
printf 'diagnóstico' >&2`)
	t.Setenv("PATH", dir)
	var out, stderr bytes.Buffer
	if err := RunInteractiveMulti(context.Background(), []string{"nmap", "aircrack-ng"}, strings.NewReader("y\n"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "pacman\n-S\n--\nnmap\naircrack-ng\n" {
		t.Fatalf("argv = %q", got)
	}
	if out.String() != "Confirmar transacción: y\n" || stderr.String() != "diagnóstico" {
		t.Fatalf("I/O = %q %q", out.String(), stderr.String())
	}
}

func TestPacmanRejectsInvalidNamesBeforeLaunching(t *testing.T) {
	for _, name := range []string{"--root=/tmp", "-x", "../nmap", "blackarch/nmap", "nmap;id", "nmap\n", ""} {
		t.Run(name, func(t *testing.T) {
			_, err := (Pacman{}).InstallCommand(context.Background(), []string{name})
			if err == nil || errors.Is(err, ErrPacmanUnavailable) {
				t.Fatalf("invalid name was not rejected: %v", err)
			}
		})
	}
}

func TestPacmanInstalledReadOnlyWithoutSudo(t *testing.T) {
	dir := t.TempDir()
	fakeExecutable(t, dir, "pacman", `if [ "$#" != 1 ] || [ "$1" != '-Qq' ]; then exit 2; fi
printf 'zmap\nnmap\n'`)
	t.Setenv("PATH", dir)
	p := Pacman{}
	if p.Available() {
		t.Fatal("installation must require sudo")
	}
	got, err := p.Installed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"nmap", "zmap"}) {
		t.Fatalf("Installed = %v", got)
	}
}

func TestPacmanUnavailableExitFailureAndCancellation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if _, err := (Pacman{}).Installed(context.Background()); !errors.Is(err, ErrPacmanUnavailable) {
		t.Fatalf("Installed = %v", err)
	}
	if err := RunInteractive(context.Background(), "nmap", nil, nil, nil); !errors.Is(err, ErrPacmanUnavailable) {
		t.Fatalf("Install = %v", err)
	}
	fakeExecutable(t, dir, "pacman", "exit 3")
	fakeExecutable(t, dir, "sudo", "exit 7")
	if err := RunInteractive(context.Background(), "nmap", nil, nil, nil); err == nil {
		t.Fatal("exit error lost")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RunInteractive(ctx, "nmap", nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel = %v", err)
	}
}
