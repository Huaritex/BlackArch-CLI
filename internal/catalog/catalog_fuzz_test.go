package catalog

import (
	"io"
	"log"
	"strings"
	"testing"
	"unicode"
)

// FuzzParse: el parser del catálogo nunca entra en pánico y toda herramienta
// aceptada tiene nombre no vacío y texto sin caracteres de control.
func FuzzParse(f *testing.F) {
	log.SetOutput(io.Discard)
	f.Add("nmap|7.9|Network scanner|scanner|https://nmap.org\n")
	f.Add("proxybroker2|1.0|desc | con barra|proxy|https://x\n")
	f.Add("a|b|c\n\n  \n|1|2|3|4\n")
	f.Add("evil\x1b]52;c;x\x07|1|d\x1b[31m|cat|h\n")
	f.Add("-rf|1|d|c|h\nname with space|1|d|c|h\n")
	f.Add(strings.Repeat("x|", 10) + "\xff\xfe\n")
	f.Fuzz(func(t *testing.T, doc string) {
		tools, stats, err := ParseWithStats(strings.NewReader(doc))
		if err != nil {
			return
		}
		if len(tools)+stats.Skipped != stats.Lines {
			t.Fatalf("estadísticas incoherentes: %d tools, %+v", len(tools), stats)
		}
		for _, tool := range tools {
			if tool.Name == "" {
				t.Fatalf("herramienta sin nombre: %+v", tool)
			}
			for _, field := range []string{tool.Name, tool.Version, tool.Description, tool.Category, tool.Homepage} {
				for _, r := range field {
					if unicode.IsControl(r) && r != '\n' && r != '\t' {
						t.Fatalf("control %U sin sanear en %+v", r, tool)
					}
				}
			}
		}
	})
}

// FuzzMergeArch: la fusión con la lista de Arch nunca entra en pánico ni
// duplica nombres que ya existían.
func FuzzMergeArch(f *testing.F) {
	f.Add("nmap")
	f.Add("")
	f.Add("zzz-no-existe")
	f.Add("\x00\xff|")
	f.Fuzz(func(t *testing.T, name string) {
		merged, err := MergeArch([]Tool{{Name: name, Description: "d", Category: "c"}})
		if err != nil {
			t.Fatalf("MergeArch: %v", err)
		}
		count := 0
		for _, tool := range merged {
			if tool.Name == name {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("nombre %q aparece %d veces tras fusionar", name, count)
		}
	})
}
