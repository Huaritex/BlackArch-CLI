// Package runner executes reviewed playbook templates without a shell.
package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/input"
	"github.com/huaritex/blackarch-cli/internal/lockfile"
	"github.com/huaritex/blackarch-cli/internal/textsafe"
)

var ErrCancelled = errors.New("ejecución cancelada")

// Executor is injectable; the production implementation uses exec.CommandContext.
type Executor interface {
	Run(context.Context, string, []string, string, io.Writer, io.Writer) error
}
type ProcessExecutor struct{}

func (ProcessExecutor) Run(ctx context.Context, name string, args []string, dir string, stdout, stderr io.Writer) error {
	executable, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	process := exec.CommandContext(ctx, executable, args...)
	process.Dir, process.Stdout, process.Stderr = dir, stdout, stderr
	// No subprocess stdin: each confirmation is consumed by the runner only.
	return process.Run()
}

// resolver lo implementan los ejecutores que pueden fijar qué binario van a
// lanzar antes de lanzarlo.
type resolver interface {
	Resolve(name string) (path, sha string, err error)
}

// Resolve localiza name en PATH y calcula la huella de su contenido.
func (ProcessExecutor) Resolve(name string) (string, string, error) {
	found, err := exec.LookPath(name)
	if err != nil {
		return "", "", err
	}
	path, err := filepath.Abs(found)
	if err != nil {
		return "", "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", "", fmt.Errorf("leer %s: %w", path, err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", "", fmt.Errorf("leer %s: %w", path, err)
	}
	return path, hex.EncodeToString(hash.Sum(nil)), nil
}

type Event struct {
	Time     time.Time `json:"time"`
	RunID    string    `json:"run_id"`
	Playbook string    `json:"playbook"`
	Target   string    `json:"target"`
	Step     int       `json:"step,omitempty"`
	Status   string    `json:"status"`
	Command  []string  `json:"command,omitempty"`
	Artifact string    `json:"artifact,omitempty"`
	Error    string    `json:"error,omitempty"`
	// Confirmation indica cómo se autorizó el paso: "interactive" (respuesta
	// leída por el runner) o "yes_flag" (--yes, sin pregunta).
	Confirmation string `json:"confirmation,omitempty"`
	// Huellas del alcance y la autorización vigentes en esta ejecución.
	ScopeSHA256         string `json:"scope_sha256,omitempty"`
	AuthorizationSHA256 string `json:"authorization_sha256,omitempty"`
	// ScopeOverrides lista las excepciones aceptadas al crear el engagement.
	ScopeOverrides []string `json:"scope_overrides,omitempty"`
	// Executable es la ruta absoluta lanzada en el paso y ExecutableSHA256 su
	// contenido justo antes de lanzarla.
	Executable       string `json:"executable,omitempty"`
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}

type Result struct {
	RunID     string          `json:"run_id"`
	Artifacts []string        `json:"artifacts"`
	Imports   []ImportOutcome `json:"imports"`
}

// Runner executes reviewed templates. NoImport skips the automatic import of
// successful artifacts into the engagement findings collection (default: import).
type Runner struct {
	Executor Executor
	NoImport bool
	// AssumeYes confirma cada paso sin preguntar (--yes). Queda registrado en
	// la auditoría como confirmation=yes_flag.
	AssumeYes bool
	// Params afina los pasos de puertos de la plantilla (lista cerrada y validada).
	Params Params
	// Now es el reloj para la ventana de autorización (nil = time.Now).
	Now func() time.Time
}

type audit struct{ log *auditlog.Log }

func (a audit) write(event Event) error {
	event.Time = time.Now().UTC()
	return a.log.Append(event)
}

// Run validates the complete target before creating processes, asks before every
// step, and refuses execution when authorization, scope or audit persistence fails.
// Only the closed registry of reviewed templates is executable; browsing other
// playbooks does not imply a reviewed execution template exists for them.
func (r Runner) Run(ctx context.Context, dir, slug, target string, stdin io.Reader, stdout, stderr io.Writer) (result Result, retErr error) {
	e, template, err := loadValidated(dir, slug, target, r.Params)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	if err := e.Scope.CheckWindow(now()); err != nil {
		return result, err
	}
	lockRoot, err := os.OpenRoot(e.Dir)
	if err != nil {
		return result, err
	}
	defer lockRoot.Close()
	if err := lockfile.Create(lockRoot, ".run.lock"); err != nil {
		return result, fmt.Errorf("engagement ocupado o bloqueado (.run.lock, %s): %w", lockfile.Describe(lockRoot, ".run.lock"), err)
	}
	defer func() {
		if err := lockRoot.Remove(".run.lock"); retErr == nil && err != nil {
			retErr = err
		}
	}()
	auditFile, err := auditlog.Open(filepath.Join(e.Dir, "audit.jsonl"))
	if err != nil {
		return result, fmt.Errorf("abrir auditoría: %w", err)
	}
	defer func() {
		if err := auditFile.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	logger := audit{log: auditFile}
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return result, err
	}
	result = Result{RunID: hex.EncodeToString(idBytes), Artifacts: []string{}, Imports: []ImportOutcome{}}
	confirmation := "interactive"
	if r.AssumeYes {
		confirmation = "yes_flag"
	}
	event := Event{RunID: result.RunID, Playbook: slug, Target: target, Status: "started", Confirmation: confirmation,
		ScopeSHA256: e.ScopeSHA256, AuthorizationSHA256: e.AuthorizationSHA256}
	if e.Scope.AllowLargeScope {
		event.ScopeOverrides = append(event.ScopeOverrides, "large_scope")
	}
	if e.Scope.AllowSpecialRanges {
		event.ScopeOverrides = append(event.ScopeOverrides, "special_ranges")
	}
	if err := logger.write(event); err != nil {
		return result, err
	}
	finish := func(status string, cause error) error {
		event.Status, event.Error = status, ""
		if cause != nil {
			event.Error = cause.Error()
		}
		if err := logger.write(event); err != nil {
			return errors.Join(cause, err)
		}
		return cause
	}
	executor := r.Executor
	if executor == nil {
		executor = ProcessExecutor{}
	}
	reader := bufio.NewReader(stdin)
	plan := buildPlan(e.Dir, slug, target, result.RunID, template, r.Params)
	for index, step := range plan.Steps {
		event.Step = step.Number
		relative, args := step.Artifact, step.Args
		event.Command, event.Artifact = append([]string{step.Executable}, args...), relative
		event.Executable, event.ExecutableSHA256 = "", ""
		if err := ctx.Err(); err != nil {
			return result, finish("cancelled", err)
		}
		if r.AssumeYes {
			fmt.Fprintf(stdout, "Paso %d/%d: %s\n(confirmado con --yes)\n", index+1, len(plan.Steps), strings.Join(event.Command, " "))
		} else {
			fmt.Fprintf(stdout, "Paso %d/%d: %s\n¿Ejecutar? [y/N]: ", index+1, len(plan.Steps), strings.Join(event.Command, " "))
			response, err := input.ReadLine(ctx, reader)
			if err != nil {
				return result, finish("cancelled", fmt.Errorf("%w: confirmación incompleta: %v", ErrCancelled, err))
			}
			switch strings.ToLower(strings.TrimSpace(response)) {
			case "y", "yes", "s", "si":
			default:
				return result, finish("cancelled", ErrCancelled)
			}
		}
		// Recheck the files after waiting for human input. A changed scope requires
		// a new invocation and fresh confirmation, never implicit widening.
		current, err := engagement.Load(e.Dir)
		if err != nil {
			return result, finish("failed", err)
		}
		if current.ScopeSHA256 != e.ScopeSHA256 || current.AuthorizationSHA256 != e.AuthorizationSHA256 {
			return result, finish("failed", errors.New("alcance o autorización cambiaron durante la ejecución"))
		}
		if err := current.Scope.Allows(target); err != nil {
			return result, finish("failed", err)
		}
		if err := current.Scope.CheckWindow(now()); err != nil {
			return result, finish("failed", err)
		}
		if err := ctx.Err(); err != nil {
			return result, finish("cancelled", err)
		}
		executable := step.Executable
		if binary, ok := executor.(resolver); ok {
			path, sha, err := binary.Resolve(step.Executable)
			if err != nil {
				return result, finish("failed", err)
			}
			executable, event.Executable, event.ExecutableSHA256 = path, path, sha
		}
		xml, err := os.OpenFile(filepath.Join(e.Dir, relative), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return result, finish("failed", err)
		}
		if err := xml.Close(); err != nil {
			return result, finish("failed", err)
		}
		outputPath := filepath.Join(e.Dir, "artifacts", fmt.Sprintf("%s-%02d.log", result.RunID, index+1))
		output, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return result, finish("failed", err)
		}
		event.Status, event.Error = "step_started", ""
		if err := logger.write(event); err != nil {
			_ = output.Close()
			return result, err
		}
		// El fin de la ventana también corta un paso en curso.
		stepCtx, cancel := ctx, context.CancelFunc(func() {})
		if e.Scope.NotAfter != nil {
			stepCtx, cancel = context.WithDeadline(ctx, *e.Scope.NotAfter)
		}
		processErr := executor.Run(stepCtx, executable, args, e.Dir, io.MultiWriter(output, stdout), io.MultiWriter(output, stderr))
		if processErr != nil && ctx.Err() == nil && errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
			processErr = fmt.Errorf("la ventana de autorización terminó durante el paso: %w", processErr)
		}
		cancel()
		syncErr := output.Sync()
		closeErr := output.Close()
		if err := errors.Join(processErr, syncErr, closeErr); err != nil {
			return result, finish("failed", err)
		}
		result.Artifacts = append(result.Artifacts, relative)
		event.Status = "step_completed"
		if err := logger.write(event); err != nil {
			return result, err
		}
		var evidenceErr string
		if r.NoImport {
			if err := checkArtifact(e.Dir, relative); err != nil {
				evidenceErr = err.Error()
				fmt.Fprintf(stderr, "Aviso: %s no es evidencia válida: %s\n", relative, textsafe.Sanitize(evidenceErr))
			}
		} else {
			outcome := importArtifact(ctx, e.Dir, relative)
			result.Imports = append(result.Imports, outcome)
			evidenceErr = outcome.Error
		}
		// El proceso terminó bien, pero la evidencia no sirve: queda registrado.
		if evidenceErr != "" {
			event.Status, event.Error = "evidence_failed", evidenceErr
			if err := logger.write(event); err != nil {
				return result, err
			}
			event.Error = ""
		}
	}
	event.Step, event.Command, event.Artifact, event.Executable, event.ExecutableSHA256 = 0, nil, "", "", ""
	return result, finish("completed", nil)
}
