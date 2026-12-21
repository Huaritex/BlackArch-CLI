package runner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPlanClosedTemplatesReadOnlyAndIPv6(t *testing.T) {
	for _, tc := range []struct {
		slug  string
		flags [][]string
	}{
		{"nmap-recon", [][]string{{"-sn", "-n"}, {"-sT", "-sV", "-n"}}},
		{"nmap-discovery", [][]string{{"-sn", "-n"}}},
		{"nmap-web", [][]string{{"-sT", "-n", "-p", "80,443,8080,8443"}}},
	} {
		t.Run(tc.slug, func(t *testing.T) {
			dir := fixture(t)
			t.Setenv("PATH", t.TempDir())
			for _, target := range []string{"192.0.2.1", "2001:db8::1"} {
				plan, err := Plan(dir, tc.slug, target)
				if err != nil {
					t.Fatal(err)
				}
				if plan.RunID != PreviewRunID || len(plan.Steps) != len(tc.flags) {
					t.Fatal(plan)
				}
				for i, step := range plan.Steps {
					want := append([]string{}, tc.flags[i]...)
					if strings.Contains(target, ":") {
						want = append([]string{"-6"}, want...)
					}
					want = append(want, "-oX", filepath.Join(dir, step.Artifact), target)
					if step.Executable != "nmap" || step.Number != i+1 || !reflect.DeepEqual(step.Args, want) {
						t.Fatalf("%+v want %v", step, want)
					}
				}
				plan.Steps[0].Args[0] = "mutated"
				again, err := Plan(dir, tc.slug, target)
				if err != nil || again.Steps[0].Args[0] == "mutated" {
					t.Fatal("plan mutated registry", err)
				}
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 3 {
				t.Fatal("plan wrote files", files, err)
			}
			artifacts, err := os.ReadDir(filepath.Join(dir, "artifacts"))
			if err != nil || len(artifacts) != 0 {
				t.Fatal("plan wrote artifacts", artifacts, err)
			}
		})
	}
}

func TestPlanRejectsInvalidScopesAndUnreviewedPlaybooks(t *testing.T) {
	dir := fixture(t)
	for _, target := range []string{"192.0.2.9", "192.0.2.0/24", "198.51.100.1", "example.com", "192.0.2.1;id", "-iL"} {
		if _, err := Plan(dir, "nmap-web", target); err == nil {
			t.Fatal("accepted", target)
		}
	}
	for _, slug := range []string{"wifi-audit", "web-recon", "osint", "unknown"} {
		if _, err := Plan(dir, slug, "192.0.2.1"); err == nil {
			t.Fatal("accepted", slug)
		}
	}
}

func TestNewTemplatesRunMatchesPreviewAndAudits(t *testing.T) {
	for _, slug := range []string{"nmap-discovery", "nmap-web"} {
		t.Run(slug, func(t *testing.T) {
			dir := fixture(t)
			plan, err := Plan(dir, slug, "192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			fake := &fakeExecutor{}
			result, err := (Runner{Executor: fake}).Run(context.Background(), dir, slug, "192.0.2.1", strings.NewReader("y\n"), io.Discard, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if len(fake.calls) != 1 || len(result.Artifacts) != 1 {
				t.Fatal(fake.calls, result)
			}
			expected := make([]string, len(plan.Steps[0].Args))
			for i, a := range plan.Steps[0].Args {
				expected[i] = strings.ReplaceAll(a, PreviewRunID, result.RunID)
			}
			if !reflect.DeepEqual(fake.calls[0].args, expected) {
				t.Fatal(fake.calls[0].args, expected)
			}
			all := events(t, dir)
			if len(all) != 4 || all[0].Status != "started" || all[1].Status != "step_started" || all[2].Status != "step_completed" || all[3].Status != "completed" {
				t.Fatal(all)
			}
			denied := &fakeExecutor{}
			_, err = (Runner{Executor: denied}).Run(context.Background(), dir, slug, "192.0.2.1", strings.NewReader("n\n"), io.Discard, io.Discard)
			if err == nil || len(denied.calls) != 0 {
				t.Fatal("denial ignored")
			}
		})
	}
}
