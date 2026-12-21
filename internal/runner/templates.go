package runner

import (
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/huaritex/blackarch-cli/internal/engagement"
)

// PreviewRunID marks paths that receive a fresh random ID only when Run starts.
const PreviewRunID = "<run-id>"

// PlannedStep is a reviewed argument vector, never a shell command.
// Artifact is relative to the engagement; -oX in Args is absolute.
type PlannedStep struct {
	Number     int      `json:"step"`
	Executable string   `json:"executable"`
	Args       []string `json:"args"`
	Artifact   string   `json:"artifact"`
}

type ExecutionPlan struct {
	Engagement string        `json:"engagement"`
	Playbook   string        `json:"playbook"`
	Target     string        `json:"target"`
	RunID      string        `json:"run_id"`
	Steps      []PlannedStep `json:"steps"`
}

type executionTemplate struct{ steps [][]string }

// This registry is intentionally closed: catalog data, user files and AI output
// cannot add commands or flags. Never execute a browsing-only playbook by default.
var reviewedTemplates = map[string]executionTemplate{
	"nmap-recon":     {steps: [][]string{{"-sn", "-n"}, {"-sT", "-sV", "-n"}}},
	"nmap-discovery": {steps: [][]string{{"-sn", "-n"}}},
	// -sV implicitly invokes NSE version scripts, so it is deliberately absent
	// from this ports-only web template. No crawling or redirect handling occurs.
	"nmap-web": {steps: [][]string{{"-sT", "-n", "-p", "80,443,8080,8443"}}},
}

func loadValidated(dir, slug, target string) (*engagement.Engagement, executionTemplate, error) {
	template, ok := reviewedTemplates[slug]
	if !ok {
		return nil, executionTemplate{}, fmt.Errorf("playbook %q sin plantilla de ejecución revisada", slug)
	}
	e, err := engagement.Load(dir)
	if err != nil {
		return nil, executionTemplate{}, fmt.Errorf("cargar engagement: %w", err)
	}
	if err := e.Scope.Allows(target); err != nil {
		return nil, executionTemplate{}, err
	}
	return e, template, nil
}

// Plan reads authorization and validates the entire target without writing any
// files, reserving a run ID or invoking executables. Paths contain <run-id> until
// execution. Run uses this same builder with an actual random ID.
func Plan(dir, slug, target string) (ExecutionPlan, error) {
	e, template, err := loadValidated(dir, slug, target)
	if err != nil {
		return ExecutionPlan{}, err
	}
	return buildPlan(e.Dir, slug, target, PreviewRunID, template), nil
}

func buildPlan(dir, slug, target, runID string, template executionTemplate) ExecutionPlan {
	plan := ExecutionPlan{Engagement: dir, Playbook: slug, Target: target, RunID: runID, Steps: make([]PlannedStep, 0, len(template.steps))}
	address := target
	if parsed, err := netip.ParsePrefix(target); err == nil {
		address = parsed.Addr().String()
	}
	parsed, _ := netip.ParseAddr(address) // Scope validation already rejected unknown syntax.
	for index, flags := range template.steps {
		args := make([]string, 0, len(flags)+4)
		if parsed.Is6() {
			args = append(args, "-6")
		}
		args = append(args, flags...)
		relative := filepath.Join("artifacts", fmt.Sprintf("%s-%02d.xml", runID, index+1))
		args = append(args, "-oX", filepath.Join(dir, relative), target)
		plan.Steps = append(plan.Steps, PlannedStep{Number: index + 1, Executable: "nmap", Args: args, Artifact: relative})
	}
	return plan
}
