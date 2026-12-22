package docs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/store"
)

// fakeBinary instala en PATH un ejecutable que escribe un archivo centinela
// al ejecutarse. Devuelve la ruta del centinela.
func fakeBinary(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "executed")
	script := "#!/bin/sh\necho ran > '" + sentinel + "'\necho 'Usage: " + name + " [options]'\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MANPATH", t.TempDir()) // sin man pages: fuerza la rama --help
	return sentinel
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestResolve_DefaultNeverExecutesTool(t *testing.T) {
	sentinel := fakeBinary(t, "zz-fake-tool")
	tool := store.Tool{Name: "zz-fake-tool", Description: "herramienta de prueba"}

	got, err := ResolveWithOptions(context.Background(), nil, tool, Options{Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if exists(sentinel) {
		t.Fatal("Resolve por defecto ejecutó el binario (centinela creado)")
	}
	if got.Source != SourceFallback {
		t.Errorf("Source = %q, se esperaba fallback", got.Source)
	}

	// Resolve() público (valor cero de Options) tampoco ejecuta.
	if _, err := Resolve(context.Background(), nil, tool); err != nil {
		t.Fatal(err)
	}
	if exists(sentinel) {
		t.Fatal("docs.Resolve ejecutó el binario")
	}
}

func TestResolve_AllowExecRunsHelp(t *testing.T) {
	sentinel := fakeBinary(t, "zz-fake-tool2")
	got, err := ResolveWithOptions(context.Background(), nil, store.Tool{Name: "zz-fake-tool2"}, Options{AllowExec: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !exists(sentinel) || got.Source != SourceHelp {
		t.Fatalf("con AllowExec se esperaba --help (source=%q, sentinel=%v)", got.Source, exists(sentinel))
	}
}

func TestResolve_ManInvocationIsPassive(t *testing.T) {
	var calls [][]string
	r := &Resolver{
		LookPath: func(string) (string, error) { return "/usr/bin/x", nil },
		RunCommand: func(_ context.Context, name string, args ...string) (string, error) {
			calls = append(calls, append([]string{name}, args...))
			return "NAME\n\tx - tool\n", nil
		},
	}
	if _, err := r.Resolve(context.Background(), store.Tool{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || strings.Join(calls[0], " ") != "man --nh --nj -- x" {
		t.Fatalf("llamadas = %v, se esperaba solo `man --nh --nj -- x`", calls)
	}
}

func TestResolve_UnsafeNamesNeverReachCommands(t *testing.T) {
	r := &Resolver{
		LookPath: func(string) (string, error) { return "/x", nil },
		RunCommand: func(_ context.Context, name string, args ...string) (string, error) {
			t.Fatalf("no debía ejecutarse %s %v", name, args)
			return "", nil
		},
		AllowExec: true,
	}
	for _, n := range []string{"./evil", "/bin/sh", "-k", "a b"} {
		if _, err := r.Resolve(context.Background(), store.Tool{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResolve_OfflineAndMetadataOnly(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("# readme remoto"))
	}))
	defer srv.Close()

	tool := store.Tool{Name: "x", Description: "desc local", Homepage: "https://github.com/o/r"}
	base := Resolver{
		LookPath:          func(string) (string, error) { return "/usr/bin/x", nil },
		RawContentBaseURL: srv.URL,
		HTTPClient:        srv.Client(),
	}

	off := base
	off.Offline = true
	off.RunCommand = func(context.Context, string, ...string) (string, error) { return "", errors.New("sin man") }
	got, _ := off.Resolve(context.Background(), tool)
	if got.Source != SourceFallback || hits.Load() != 0 {
		t.Errorf("offline: source=%q hits=%d", got.Source, hits.Load())
	}

	meta := base
	meta.MetadataOnly = true
	meta.RunCommand = func(context.Context, string, ...string) (string, error) {
		t.Fatal("metadata-only no debe ejecutar comandos")
		return "", nil
	}
	got, _ = meta.Resolve(context.Background(), tool)
	if got.Source != SourceFallback || got.Content != "desc local" || hits.Load() != 0 {
		t.Errorf("metadata-only: %+v hits=%d", got, hits.Load())
	}
}

const pacmanQi = "Name            : nmap\nVersion         : 7.99-1\nDescription     : Utility for network discovery\nURL             : https://nmap.org\n"

func fakePacman(qi, si string, man string) func(context.Context, string, ...string) (string, error) {
	return func(_ context.Context, name string, args ...string) (string, error) {
		switch {
		case name == "pacman" && args[0] == "-Qi" && qi != "":
			return qi, nil
		case name == "pacman" && args[0] == "-Si" && si != "":
			return si, nil
		case name == "man" && man != "":
			return man, nil
		case name == "pacman":
			return "error: package '" + args[2] + "' was not found\n", errors.New("exit status 1")
		}
		return "", errors.New("no encontrado")
	}
}

func TestResolveLocal_ArchRepos(t *testing.T) {
	r := &Resolver{
		LookPath:   func(string) (string, error) { return "", errors.New("no") },
		RunCommand: fakePacman(pacmanQi, "", "NAME\n\tnmap - scanner\n"),
	}
	got, err := r.ResolveLocal(context.Background(), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != OriginArchRepos || got.Doc.Source != SourceMan || got.Tool.Version != "7.99-1" {
		t.Errorf("%+v", got)
	}

	// Sin man: cae a la descripción del paquete, sin ejecutar nada.
	r.RunCommand = fakePacman(pacmanQi, "", "")
	got, err = r.ResolveLocal(context.Background(), "nmap")
	if err != nil || got.Doc.Source != SourceFallback || !strings.Contains(got.Doc.Content, "network discovery") {
		t.Errorf("%+v err=%v", got, err)
	}
}

func TestResolveLocal_PathOnlyAndUnknown(t *testing.T) {
	r := &Resolver{
		LookPath:   func(string) (string, error) { return "/usr/local/bin/foo", nil },
		RunCommand: fakePacman("", "", ""),
	}
	got, err := r.ResolveLocal(context.Background(), "foo")
	if err != nil || got.Origin != OriginPATH {
		t.Fatalf("%+v err=%v", got, err)
	}

	// Solo man page: origen desconocida.
	r.LookPath = func(string) (string, error) { return "", errors.New("no") }
	r.RunCommand = fakePacman("", "", "NAME\n\tfoo - x\n")
	got, err = r.ResolveLocal(context.Background(), "foo")
	if err != nil || got.Origin != OriginUnknown {
		t.Fatalf("%+v err=%v", got, err)
	}

	// Nada: error claro.
	r.RunCommand = fakePacman("", "", "")
	if _, err = r.ResolveLocal(context.Background(), "foo"); !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("err = %v", err)
	}
}

func TestResolveLocal_DefaultNeverExecutes(t *testing.T) {
	sentinel := fakeBinary(t, "zz-fake-local")
	r := NewResolver(nil, Options{Offline: true})
	got, err := r.ResolveLocal(context.Background(), "zz-fake-local")
	if err != nil || got.Origin != OriginPATH {
		t.Fatalf("%+v err=%v", got, err)
	}
	if exists(sentinel) {
		t.Fatal("ResolveLocal ejecutó el binario")
	}
}
