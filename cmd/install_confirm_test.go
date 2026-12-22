package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/install"
)

// fakePacman deja en PATH solo un sudo y un pacman falsos: ningún test de este
// archivo puede llegar al sudo real. El sudo falso anota sus argumentos y lo
// que recibe por stdin.
func fakePacman(t *testing.T) (marker string) {
	t.Helper()
	dir := t.TempDir()
	marker = filepath.Join(dir, "called")
	t.Setenv("MARKER", marker)
	t.Setenv("PATH", dir)
	for name, body := range map[string]string{
		"sudo":   "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$MARKER\"\nwhile IFS= read -r line; do printf 'stdin:%s\\n' \"$line\" >> \"$MARKER\"; done\n",
		"pacman": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return marker
}

func pipedInput(t *testing.T, data string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if _, err := w.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return r
}

// useFakeTTY sustituye /dev/tty por un archivo con el contenido dado.
func useFakeTTY(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tty")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := openTTY
	openTTY = func() (*os.File, error) { return os.Open(path) }
	t.Cleanup(func() { openTTY = previous })
}

// "yes | blackarch-cli install x" no puede instalar nada sin --yes.
func TestInstallRejectsPipedConfirmation(t *testing.T) {
	seedCatalog(t)
	marker := fakePacman(t)
	c, _ := commandIO("")
	c.SetIn(pipedInput(t, "y\ny\n"))
	if err := runInstall(c, []string{"nmap"}); err == nil {
		t.Error("una confirmación por tubería fue aceptada")
	}
	if got, err := os.ReadFile(marker); !os.IsNotExist(err) {
		t.Fatalf("sudo se ejecutó con entrada por tubería: %q", got)
	}
}

func yesInstallCommand(t *testing.T, stdin string) *cobra.Command {
	t.Helper()
	c, _ := commandIO("")
	c.SetIn(pipedInput(t, stdin))
	c.Flags().Bool("yes", true, "")
	return c
}

// Con --yes, lo que venga por la tubería no llega a sudo ni a pacman, y la
// instalación queda registrada.
func TestInstallYesKeepsPipeAwayFromPacman(t *testing.T) {
	seedCatalog(t)
	marker := fakePacman(t)
	useFakeTTY(t, "desde-la-terminal\n")
	if err := runInstall(yesInstallCommand(t, "y\ny\n"), []string{"nmap"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "pacman\n-S\n--\nnmap\nstdin:desde-la-terminal\n" {
		t.Fatalf("args/stdin %q", got)
	}
	path, err := install.AuditPath()
	if err != nil {
		t.Fatal(err)
	}
	report, lines, err := auditlog.Read(path)
	if err != nil || report.Entries != 2 {
		t.Fatalf("registro: %+v %v", report, err)
	}
	for i, status := range []string{"started", "completed"} {
		var record install.AuditRecord
		if err := json.Unmarshal(lines[i], &record); err != nil {
			t.Fatal(err)
		}
		if record.Status != status || record.Confirmation != "yes_flag" || record.Source != "cli" || len(record.Packages) != 1 {
			t.Fatalf("línea %d: %+v", i+1, record)
		}
	}
}

func TestInstallWithoutTerminalOrAuditDoesNothing(t *testing.T) {
	seedCatalog(t)
	marker := fakePacman(t)

	previous := openTTY
	openTTY = func() (*os.File, error) { return nil, errors.New("sin terminal") }
	t.Cleanup(func() { openTTY = previous })
	if err := runInstall(yesInstallCommand(t, "y\n"), []string{"nmap"}); err == nil {
		t.Fatal("instaló sin terminal")
	}

	useFakeTTY(t, "")
	path, err := install.AuditPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("no es json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runInstall(yesInstallCommand(t, "y\n"), []string{"nmap"}); err == nil {
		t.Fatal("instaló sin poder registrar")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("sudo se ejecutó")
	}
}

func TestPlaybookInstallRejectsPipedConfirmation(t *testing.T) {
	marker := fakePacman(t)
	c, _ := commandIO("")
	c.SetIn(pipedInput(t, "y\ny\n"))
	if err := installPlaybookTools(c, []string{"nmap"}); err == nil {
		t.Fatal("una confirmación por tubería fue aceptada")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("sudo se ejecutó")
	}
}
