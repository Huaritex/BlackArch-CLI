package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/doctor"
	"github.com/huaritex/blackarch-cli/internal/store"
)

const fakeDoctorKey = "sk-or-FAKE-CMD-TEST-4d2e90"

type fakeDoctorPackages struct{}

func (fakeDoctorPackages) Installed(context.Context) ([]string, error) {
	return []string{"nmap"}, nil
}

// useDoctorConfig reemplaza las dependencias reales por fakes y restaura el
// estado global (jsonOutput, doctorConfig) al terminar el test.
func useDoctorConfig(t *testing.T, mutate func(*doctor.Config)) {
	t.Helper()
	prevConfig, prevJSON := doctorConfig, jsonOutput
	t.Cleanup(func() {
		doctorConfig = prevConfig
		jsonOutput = prevJSON
	})
	doctorConfig = func(string) (doctor.Config, error) {
		dir := t.TempDir()
		osRelease := filepath.Join(dir, "os-release")
		if err := os.WriteFile(osRelease, []byte("ID=arch\nNAME=\"Arch Linux\"\n"), 0o600); err != nil {
			return doctor.Config{}, err
		}
		cfg := doctor.Config{
			OSReleasePath: osRelease,
			DBPath:        filepath.Join(dir, "catalog.db"),
			DTDPath:       filepath.Join(dir, "missing.dtd"),
			EvidenceDir:   dir,
			LookPath:      func(name string) (string, error) { return "/usr/bin/" + name, nil },
			Getenv: func(k string) string {
				return map[string]string{"BLACKARCH_AI_PROVIDER": "openrouter", "OPENROUTER_API_KEY": fakeDoctorKey, "OPENROUTER_MODEL": "test/model"}[k]
			},
			Packages: fakeDoctorPackages{},
			PacmanQi: func(context.Context, string) (string, error) { return "7.95-1", nil },
		}
		mutate(&cfg)
		return cfg, nil
	}
}

func doctorCommand() (*cobra.Command, *bytes.Buffer) {
	out := &bytes.Buffer{}
	c := &cobra.Command{}
	c.SetOut(out)
	c.SetContext(context.Background())
	return c, out
}

func TestDoctorFailsWhenPacmanMissing(t *testing.T) {
	useDoctorConfig(t, func(cfg *doctor.Config) {
		cfg.LookPath = func(name string) (string, error) {
			if name == "pacman" {
				return "", errors.New("not found")
			}
			return "/usr/bin/" + name, nil
		}
	})
	c, out := doctorCommand()
	err := runDoctor(c, nil)
	if err == nil || !errors.Is(err, doctor.ErrChecksFailed) {
		t.Fatalf("err = %v, quería ErrChecksFailed", err)
	}
	if strings.Contains(out.String(), "sistema listo") || strings.Contains(out.String(), "advertencias") {
		t.Fatalf("no debe imprimir éxito con FAIL: %s", out.String())
	}
	if !strings.Contains(out.String(), "Gestor de paquetes") {
		t.Fatalf("tabla sin el check de pacman: %s", out.String())
	}
}

func TestDoctorMissingDatabaseFailsWithUpdateHint(t *testing.T) {
	useDoctorConfig(t, func(*doctor.Config) {})
	c, out := doctorCommand()
	if err := runDoctor(c, nil); err == nil {
		t.Fatal("se esperaba error con base inexistente")
	}
	if !strings.Contains(out.String(), "blackarch-cli update") {
		t.Fatalf("falta sugerencia de update: %s", out.String())
	}
}

func TestDoctorWarningsDoNotFail(t *testing.T) {
	useDoctorConfig(t, func(cfg *doctor.Config) {
		// Base real y sincronizada: el único WARN es el DTD ausente.
		db, err := store.Open(context.Background(), cfg.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.ReplaceCatalog(context.Background(), []store.Tool{{Name: "nmap", Version: "7", Description: "d", Category: "scanner"}}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	})
	c, out := doctorCommand()
	if err := runDoctor(c, nil); err != nil {
		t.Fatalf("WARN no debe fallar: %v", err)
	}
	if !strings.Contains(out.String(), "listo con advertencias") {
		t.Fatalf("falta veredicto con advertencias: %s", out.String())
	}
}

func TestDoctorJSONIsValidAndFailsOnFail(t *testing.T) {
	useDoctorConfig(t, func(*doctor.Config) {})
	jsonOutput = true
	c, out := doctorCommand()
	err := runDoctor(c, nil)
	if err == nil {
		t.Fatal("se esperaba error con FAIL")
	}
	var decoded struct {
		Checks  []doctor.Check `json:"checks"`
		Summary doctor.Summary `json:"summary"`
	}
	if jerr := json.Unmarshal(out.Bytes(), &decoded); jerr != nil {
		t.Fatalf("JSON inválido: %v\n%s", jerr, out.String())
	}
	if len(decoded.Checks) != 10 || decoded.Summary.Result != doctor.ResultFailed || decoded.Summary.Fail == 0 {
		t.Fatalf("JSON = %+v", decoded.Summary)
	}
}

func TestDoctorAPIKeyNeverInOutput(t *testing.T) {
	useDoctorConfig(t, func(*doctor.Config) {})

	c, out := doctorCommand()
	err := runDoctor(c, nil)
	if err != nil && strings.Contains(err.Error(), fakeDoctorKey) {
		t.Fatalf("la clave aparece en el error: %v", err)
	}
	if strings.Contains(out.String(), fakeDoctorKey) || strings.Contains(out.String(), fakeDoctorKey[:10]) {
		t.Fatalf("la clave aparece en la tabla")
	}

	jsonOutput = true
	c, out = doctorCommand()
	err = runDoctor(c, nil)
	if err != nil && strings.Contains(err.Error(), fakeDoctorKey) {
		t.Fatalf("la clave aparece en el error JSON: %v", err)
	}
	if strings.Contains(out.String(), fakeDoctorKey) || strings.Contains(out.String(), fakeDoctorKey[:10]) {
		t.Fatalf("la clave aparece en el JSON")
	}
}
