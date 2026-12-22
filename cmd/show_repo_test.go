package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// showFakePacman deja en PATH un pacman que responde -Qi/-Si con lo dado; una
// respuesta vacía se comporta como paquete inexistente.
func showFakePacman(t *testing.T, qi, si string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \"$1\" in\n-Qi) out='" + qi + "' ;;\n-Si) out='" + si + "' ;;\nesac\n" +
		"if [ -z \"$out\" ]; then echo \"error: package '$3' was not found\" >&2; exit 1; fi\nprintf '%s\\n' \"$out\"\n"
	if err := os.WriteFile(filepath.Join(dir, "pacman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func showText(t *testing.T, name string) string {
	t.Helper()
	showFlags(t)
	jsonOutput, showMetaOnly = false, true
	c, out := commandIO("")
	if err := runShow(c, []string{name}); err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(out.String()), " ")
}

func TestShowSeparatesRepositoryFromCategory(t *testing.T) {
	const si = "Repository : cachyos-extra-v4\nName : zz-repo\nVersion : 1.0-1"
	for _, tc := range []struct{ name, qi, si, repo string }{
		{"solo en repos", "", si, "cachyos-extra-v4"},
		{"instalado: -Qi no informa repositorio", "Name : zz-repo\nVersion : 1.0-1", si, "cachyos-extra-v4"},
		{"instalado fuera de los repos", "Name : zz-repo\nVersion : 1.0-1", "", "—"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seedCatalog(t)
			t.Setenv("MANPATH", t.TempDir())
			showFakePacman(t, tc.qi, tc.si)
			got := showText(t, "zz-repo")
			for _, want := range []string{"Categoría: —", "Repositorio: " + tc.repo} {
				if !strings.Contains(got, want) {
					t.Errorf("falta %q en %q", want, got)
				}
			}
		})
	}
}

func TestShowPathOnlyToolIsNotAttributedToBlackArch(t *testing.T) {
	seedCatalog(t)
	showFakeBinary(t, "zz-repo")
	showFakePacman(t, "", "")
	got := showText(t, "zz-repo")
	if !strings.Contains(got, "Repositorio: —") || strings.Contains(got, "Repositorio: BlackArch") {
		t.Fatalf("repositorio inventado: %q", got)
	}
}

func TestShowJSONRepository(t *testing.T) {
	seedCatalog(t)
	t.Setenv("MANPATH", t.TempDir())
	showFakePacman(t, "", "Repository : extra\nName : zz-repo")
	showFlags(t)
	showMetaOnly = true
	for name, want := range map[string]string{"zz-repo": "extra", "nmap": "blackarch"} {
		c, out := commandIO("")
		if err := runShow(c, []string{name}); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Repository string `json:"repository"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Repository != want {
			t.Errorf("%s: repository = %q, want %q (%v)", name, got.Repository, want, err)
		}
	}
}
