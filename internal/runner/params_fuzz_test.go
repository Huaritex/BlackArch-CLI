package runner

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// FuzzParamsValidate comprueba la gramática cerrada de --ports/--top-ports: lo
// que Validate acepta solo contiene dígitos, comas y guiones, y el argv
// resultante nunca introduce flags ajenos a la plantilla revisada.
func FuzzParamsValidate(f *testing.F) {
	f.Add("80", 0)
	f.Add("22,80,8000-8100,65535", 0)
	f.Add("--script=vuln", 0)
	f.Add("80;id", 0)
	f.Add("-iL/etc/passwd", 0)
	f.Add("", 100)
	f.Add("80", 10)
	f.Add("８０\n81", -1)
	f.Fuzz(func(t *testing.T, ports string, top int) {
		p := Params{Ports: ports, TopPorts: top}
		if err := p.Validate(); err != nil {
			return
		}
		if strings.Trim(p.Ports, "0123456789,-") != "" {
			t.Fatalf("Ports aceptado con caracteres fuera de la gramática: %q", p.Ports)
		}
		if p.Ports != "" && (strings.HasPrefix(p.Ports, "-") || strings.Contains(p.Ports, ",-")) {
			t.Fatalf("Ports aceptado con elemento que empieza por '-': %q", p.Ports)
		}
		if p.TopPorts < 0 || p.TopPorts > maxPort || (p.Ports != "" && p.TopPorts != 0) {
			t.Fatalf("TopPorts/Ports incoherentes: %+v", p)
		}
		fixed := map[string]bool{"-6": true, "-p": true, "--top-ports": true, "-oX": true}
		for slug, template := range reviewedTemplates {
			for _, step := range template.steps {
				for _, flag := range step.flags {
					fixed[flag] = true
				}
			}
			plan := buildPlan("/eng", slug, "192.0.2.1", PreviewRunID, template, p)
			for _, planned := range plan.Steps {
				for i, arg := range planned.Args {
					if strings.HasPrefix(arg, "-") && !fixed[arg] {
						t.Fatalf("%s: argumento inesperado %q en %v (params %+v)", slug, arg, planned.Args, p)
					}
					if arg == "-p" && i+1 < len(planned.Args) && p.Ports != "" && planned.Args[i+1] != p.Ports {
						t.Fatalf("%s: valor de -p alterado: %v", slug, planned.Args)
					}
					if arg == "--top-ports" && (i+1 >= len(planned.Args) || planned.Args[i+1] != strconv.Itoa(p.TopPorts)) {
						t.Fatalf("%s: valor de --top-ports alterado: %v", slug, planned.Args)
					}
				}
				if slices.Contains(planned.Args, "-p") && slices.Contains(planned.Args, "--top-ports") {
					t.Fatalf("%s: -p y --top-ports juntos: %v", slug, planned.Args)
				}
			}
		}
	})
}
