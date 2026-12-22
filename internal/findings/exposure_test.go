package findings

import (
	"strings"
	"testing"
)

func TestParseAllowList(t *testing.T) {
	rules, err := ParseAllowList("22,80/tcp,8000-8100,53/udp")
	if err != nil || len(rules) != 4 || rules[2].Lo != 8000 || rules[2].Hi != 8100 || rules[3].Protocol != "udp" {
		t.Fatalf("%+v %v", rules, err)
	}
	if r, err := ParseAllowList("none"); err != nil || len(r) != 0 {
		t.Fatalf("none: %+v %v", r, err)
	}
	for _, bad := range []string{"", "  ", "0", "65536", "22;id", "80-70", "22,", "a", "２２", "22/sctp", "-p", "22 80", strings.Repeat("1,", 70), strings.Repeat("1", 300)} {
		if _, err := ParseAllowList(bad); err == nil {
			t.Errorf("%q debía rechazarse", bad)
		}
	}
}

func TestExposureOf(t *testing.T) {
	result := AssetsResult{Assets: []Asset{{
		Host: "10.0.0.5",
		OpenPorts: []AssetPort{
			{Protocol: "tcp", Port: 22}, {Protocol: "tcp", Port: 6379}, {Protocol: "udp", Port: 53}, {Protocol: "tcp", Port: 53},
		},
		IndeterminatePorts: []IndeterminatePort{{Protocol: "tcp", Port: 445, Observations: []PortObservation{{State: ClassOpen}, {State: ClassClosed}}}},
	}}}
	rules, _ := ParseAllowList("22,53/udp")
	rep := exposureOf(result, rules)
	if rep.OpenChecked != 4 || len(rep.Unexpected) != 2 || rep.Indeterminate != 1 {
		t.Fatalf("%+v", rep)
	}
	if rep.Unexpected[0].Port != 6379 || rep.Unexpected[1].Protocol != "tcp" || rep.Unexpected[1].Port != 53 {
		t.Fatalf("%+v", rep.Unexpected)
	}
	none, _ := ParseAllowList("none")
	if got := exposureOf(result, none); len(got.Unexpected) != 4 {
		t.Fatalf("none permite 0: %+v", got)
	}
}

func TestExposureIndeterminatePorts(t *testing.T) {
	obs := func(states ...StateClass) []PortObservation {
		out := make([]PortObservation, len(states))
		for i, state := range states {
			out[i] = PortObservation{State: state}
		}
		return out
	}
	result := AssetsResult{SkippedLegacy: 2, Assets: []Asset{{Host: "10.0.0.5", IndeterminatePorts: []IndeterminatePort{
		// Abierto en todas (discrepa el servicio): es exposición segura.
		{Protocol: "tcp", Port: 6379, Observations: obs(ClassOpen, ClassOpen)},
		{Protocol: "tcp", Port: 445, Observations: obs(ClassOpen, ClassClosed)},
		{Protocol: "udp", Port: 161, Observations: obs(ClassAmbiguous, ClassClosed)},
		// Ninguna observación abierta: no es exposición ni duda.
		{Protocol: "tcp", Port: 25, Observations: obs(ClassClosed, ClassFiltered)},
	}}}}
	rep := exposureOf(result, nil)
	if len(rep.Unexpected) != 1 || rep.Unexpected[0].Port != 6379 || rep.OpenChecked != 1 || rep.Indeterminate != 2 || rep.SkippedLegacy != 2 {
		t.Fatalf("%+v", rep)
	}
}

func FuzzParseAllowList(f *testing.F) {
	for _, seed := range []string{"22", "22,80/tcp,8000-8100,53/udp", "none", "1-65535", "22;id", "80-70", "/tcp", "22-", "２２"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		rules, err := ParseAllowList(spec)
		if err != nil {
			return
		}
		if len(rules) > maxAllowItems {
			t.Fatalf("%q: %d reglas", spec, len(rules))
		}
		for _, rule := range rules {
			if rule.Lo < 1 || rule.Hi > 65535 || rule.Lo > rule.Hi {
				t.Fatalf("%q: rango inválido %+v", spec, rule)
			}
			if rule.Protocol != "" && rule.Protocol != "tcp" && rule.Protocol != "udp" {
				t.Fatalf("%q: protocolo %q", spec, rule.Protocol)
			}
		}
	})
}
