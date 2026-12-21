// Package runner executes reviewed playbook templates without a shell.
package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/input"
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
}

type audit struct{ file *os.File }

func (a audit) write(event Event) error {
	event.Time = time.Now().UTC()
	if err := json.NewEncoder(a.file).Encode(event); err != nil {
		return fmt.Errorf("escribir auditoría: %w", err)
	}
	if err := a.file.Sync(); err != nil {
		return fmt.Errorf("persistir auditoría: %w", err)
	}
	return nil
}

func openAudit(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("audit.jsonl debe ser un archivo regular privado")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
}

// Run validates the complete target before creating processes, asks before every
// step, and refuses execution when authorization, scope or audit persistence fails.
// Only the closed registry of reviewed templates is executable; browsing other
// playbooks does not imply a reviewed execution template exists for them.
func (r Runner) Run(ctx context.Context, dir, slug, target string, stdin io.Reader, stdout, stderr io.Writer) (result Result, retErr error) {
	e, template, err := loadValidated(dir, slug, target)
	if err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	lock, err := os.OpenFile(filepath.Join(e.Dir, ".run.lock"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return result, fmt.Errorf("engagement ocupado o bloqueado (.run.lock): %w", err)
	}
	if err := lock.Close(); err != nil {
		return result, err
	}
	defer func() {
		if err := os.Remove(filepath.Join(e.Dir, ".run.lock")); retErr == nil && err != nil {
			retErr = err
		}
	}()
	auditFile, err := openAudit(filepath.Join(e.Dir, "audit.jsonl"))
	if err != nil {
		return result, fmt.Errorf("abrir auditoría: %w", err)
	}
	defer func() {
		if err := auditFile.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	logger := audit{file: auditFile}
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return result, err
	}
	result = Result{RunID: hex.EncodeToString(idBytes), Artifacts: []string{}, Imports: []ImportOutcome{}}
	confirmation := "interactive"
	if r.AssumeYes {
		confirmation = "yes_flag"
	}
	event := Event{RunID: result.RunID, Playbook: slug, Target: target, Status: "started", Confirmation: confirmation}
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
	plan := buildPlan(e.Dir, slug, target, result.RunID, template)
	for index, step := range plan.Steps {
		event.Step = step.Number
		relative, args := step.Artifact, step.Args
		event.Command, event.Artifact = append([]string{step.Executable}, args...), relative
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
		if !reflect.DeepEqual(current.Scope, e.Scope) || current.Authorization != e.Authorization {
			return result, finish("failed", errors.New("alcance o autorización cambiaron durante la ejecución"))
		}
		if err := current.Scope.Allows(target); err != nil {
			return result, finish("failed", err)
		}
		if err := ctx.Err(); err != nil {
			return result, finish("cancelled", err)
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
		processErr := executor.Run(ctx, step.Executable, args, e.Dir, io.MultiWriter(output, stdout), io.MultiWriter(output, stderr))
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
		if !r.NoImport {
			result.Imports = append(result.Imports, importArtifact(ctx, e.Dir, relative))
		}
	}
	event.Step, event.Command, event.Artifact = 0, nil, ""
	return result, finish("completed", nil)
}
