package runner

import (
	"fmt"
	"math/big"
	"net/netip"
	"path/filepath"
	"time"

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
	// Addresses es cuántas direcciones abarca el objetivo (texto: un prefijo
	// IPv6 amplio no cabe en un entero).
	Addresses string `json:"addresses"`
	// WindowWarning avisa en la vista previa de que run rechazaría ahora.
	WindowWarning string `json:"window_warning,omitempty"`
}

// templateStep es un paso revisado. portScan marca los pasos que comprueban
// puertos TCP y por tanto aceptan Params; los de descubrimiento (-sn) no.
type templateStep struct {
	flags    []string
	portScan bool
}

type executionTemplate struct{ steps []templateStep }

// This registry is intentionally closed: catalog data, user files and AI output
// cannot add commands or flags. Never execute a browsing-only playbook by default.
var reviewedTemplates = map[string]executionTemplate{
	"nmap-recon":     {steps: []templateStep{{flags: []string{"-sn", "-n"}}, {flags: []string{"-sT", "-sV", "-n"}, portScan: true}}},
	"nmap-discovery": {steps: []templateStep{{flags: []string{"-sn", "-n"}}}},
	// -sV implicitly invokes NSE version scripts, so it is deliberately absent
	// from this ports-only web template. No crawling or redirect handling occurs.
	"nmap-web": {steps: []templateStep{{flags: []string{"-sT", "-n", "-p", webPorts}, portScan: true}}},
}

func (t executionTemplate) hasPortStep() bool {
	for _, step := range t.steps {
		if step.portScan {
			return true
		}
	}
	return false
}

const webPorts = "80,443,8080,8443"

func loadValidated(dir, slug, target string, params Params) (*engagement.Engagement, executionTemplate, error) {
	if err := params.Validate(); err != nil {
		return nil, executionTemplate{}, err
	}
	template, ok := reviewedTemplates[slug]
	if !ok {
		return nil, executionTemplate{}, fmt.Errorf("playbook %q sin plantilla de ejecución revisada", slug)
	}
	if params != (Params{}) && !template.hasPortStep() {
		return nil, executionTemplate{}, fmt.Errorf("la plantilla %q no comprueba puertos: --ports y --top-ports no aplican", slug)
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
	return PlanWith(dir, slug, target, Params{})
}

// PlanWith es Plan con parámetros de puertos validados (ver Params).
func PlanWith(dir, slug, target string, params Params) (ExecutionPlan, error) {
	e, template, err := loadValidated(dir, slug, target, params)
	if err != nil {
		return ExecutionPlan{}, err
	}
	plan := buildPlan(e.Dir, slug, target, PreviewRunID, template, params)
	if err := e.Scope.CheckWindow(time.Now()); err != nil {
		plan.WindowWarning = err.Error()
	}
	return plan, nil
}

func buildPlan(dir, slug, target, runID string, template executionTemplate, params Params) ExecutionPlan {
	plan := ExecutionPlan{Engagement: dir, Playbook: slug, Target: target, RunID: runID, Steps: make([]PlannedStep, 0, len(template.steps))}
	address := target
	if parsed, err := netip.ParsePrefix(target); err == nil {
		address = parsed.Addr().String()
	}
	parsed, _ := netip.ParseAddr(address) // Scope validation already rejected unknown syntax.
	plan.Addresses = addressCount(target)
	for index, step := range template.steps {
		args := make([]string, 0, len(step.flags)+6)
		if parsed.Is6() {
			args = append(args, "-6")
		}
		args = append(args, step.flags...)
		if step.portScan {
			args = params.apply(args)
		}
		relative := filepath.Join("artifacts", fmt.Sprintf("%s-%02d.xml", runID, index+1))
		args = append(args, "-oX", filepath.Join(dir, relative), target)
		plan.Steps = append(plan.Steps, PlannedStep{Number: index + 1, Executable: "nmap", Args: args, Artifact: relative})
	}
	return plan
}

func addressCount(target string) string {
	prefix, err := netip.ParsePrefix(target)
	if err != nil {
		return "1"
	}
	return new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits())).String()
}
