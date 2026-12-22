package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/evidencebundle"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/spf13/cobra"
)

func runSub(t *testing.T, c *cobra.Command, args ...string) (string, error) {
	t.Helper()
	out := &bytes.Buffer{}
	c.SetOut(out)
	c.SetErr(&bytes.Buffer{})
	c.SetArgs(args)
	c.SilenceUsage, c.SilenceErrors = true, true
	err := c.ExecuteContext(context.Background())
	return out.String(), err
}

func appendAudit(t *testing.T, dir string, events ...map[string]any) {
	t.Helper()
	l, err := auditlog.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, e := range events {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditShowTimelineFilterAndTamper(t *testing.T) {
	jsonOutput = false
	e, _ := findingsFixture(t)
	hostile := "192.0.2.9" + hostileOSC52
	appendAudit(t, e.Dir,
		map[string]any{"time": "2026-01-02T03:04:05Z", "run_id": "r1", "playbook": "nmap-recon", "target": "192.0.2.5", "step": 1, "status": "started", "confirmation": "yes_flag", "command": []string{"nmap", "-sn", "192.0.2.5"}},
		map[string]any{"time": "2026-01-02T03:05:00Z", "run_id": "r2", "playbook": "nmap-web", "target": hostile, "status": "failed", "error": "boom"},
	)
	out, err := runSub(t, newAuditShowCommand(), e.Dir)
	if err != nil || !strings.Contains(out, "yes_flag") || !strings.Contains(out, "nmap -sn 192.0.2.5") || !strings.Contains(out, "Cadena consistente: 2 entradas") {
		t.Fatalf("show: %v\n%s", err, out)
	}
	if strings.ContainsAny(out, "\u009d\u009c\x1b") {
		t.Fatalf("la salida no debe llevar caracteres de control: %q", out)
	}
	out, err = runSub(t, newAuditShowCommand(), e.Dir, "--run", "r2")
	if err != nil || strings.Contains(out, "nmap-recon") || !strings.Contains(out, "nmap-web") {
		t.Fatalf("--run: %v\n%s", err, out)
	}
	if out, err = runSub(t, newAuditShowCommand(), e.Dir, "--last", "1"); err != nil || strings.Contains(out, "nmap-recon") {
		t.Fatalf("--last: %v\n%s", err, out)
	}
	if _, err = runSub(t, newAuditShowCommand(), e.Dir, "--last", "-1"); err == nil {
		t.Fatal("--last negativo debe fallar")
	}

	path := filepath.Join(e.Dir, "audit.jsonl")
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "nmap-recon", "nmap-xxxxx", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	out, err = runSub(t, newAuditShowCommand(), e.Dir)
	if err == nil || !strings.Contains(err.Error(), "NO íntegra") || strings.Contains(out, "nmap-web") {
		t.Fatalf("un registro alterado no debe mostrarse: %v\n%s", err, out)
	}
}

func TestEvidenceVerifyAuditAnchor(t *testing.T) {
	jsonOutput = false
	e, xml := findingsFixture(t)
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsImport(c, []string{xml}); err != nil {
		t.Fatal(err)
	}
	appendAudit(t, e.Dir, map[string]any{"status": "started", "run_id": "r1"}, map[string]any{"status": "done", "run_id": "r1"})
	zipPath := filepath.Join(t.TempDir(), "b.zip")
	if _, err := evidencebundle.Export(context.Background(), e.Dir, zipPath); err != nil {
		t.Fatal(err)
	}
	verify := func() (string, error) {
		var v *cobra.Command
		for _, sub := range newEngagementEvidenceCommands() {
			if strings.HasPrefix(sub.Use, "verify") {
				v = sub
			}
		}
		return runSub(t, v, zipPath, "--audit", e.Dir)
	}
	if out, err := verify(); err != nil || !strings.Contains(out, "coherente con el ancla") {
		t.Fatalf("ancla válida: %v\n%s", err, out)
	}
	appendAudit(t, e.Dir, map[string]any{"status": "later", "run_id": "r2"}) // crecer es legítimo
	if out, err := verify(); err != nil || !strings.Contains(out, "1 posteriores") {
		t.Fatalf("auditoría con entradas nuevas: %v\n%s", err, out)
	}
	path := filepath.Join(e.Dir, "audit.jsonl")
	ls := strings.Split(strings.TrimSuffix(mustRead(t, path), "\n"), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(ls[:1], "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(); err == nil || !strings.Contains(err.Error(), "truncado") {
		t.Fatalf("truncado debe detectarse: %v", err)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFindingsCheckAllowPorts(t *testing.T) {
	jsonOutput = false
	e, xml := findingsFixture(t)
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsImport(c, []string{xml}); err != nil {
		t.Fatal(err)
	}
	assets, err := findings.Assets(context.Background(), e.Dir)
	if err != nil || len(assets.Assets) == 0 || len(assets.Assets[0].OpenPorts) == 0 {
		t.Fatalf("el fixture debe tener puertos abiertos: %+v %v", assets, err)
	}
	run := func(args ...string) (string, error) {
		cc := newFindingsCheckCommand()
		cc.Flags().String("engagement", e.Dir, "")
		return runSub(t, cc, args...)
	}
	if _, err := run(); err == nil || !strings.Contains(err.Error(), "--allow-ports") {
		t.Fatalf("sin --allow-ports debe fallar: %v", err)
	}
	if _, err := run("--allow-ports", "22;id"); err == nil {
		t.Fatal("lista inválida debe fallar")
	}
	out, err := run("--allow-ports", "none")
	if err == nil || !strings.Contains(err.Error(), "fuera de la lista") || !strings.Contains(out, "HOST") {
		t.Fatalf("none debe marcar infracciones: %v\n%s", err, out)
	}
	var ports []string
	for _, p := range assets.Assets[0].OpenPorts {
		ports = append(ports, strconv.Itoa(p.Port))
	}
	if out, err = run("--allow-ports", strings.Join(ports, ",")); err != nil || !strings.Contains(out, "Fuera de la lista: 0") {
		t.Fatalf("todos permitidos: %v\n%s", err, out)
	}
}

func TestFindingsCheckEmptyInventoryFailsAndStrict(t *testing.T) {
	jsonOutput = false
	e, xml := findingsFixture(t)
	run := func(args ...string) error {
		cc := newFindingsCheckCommand()
		cc.Flags().String("engagement", e.Dir, "")
		_, err := runSub(t, cc, args...)
		return err
	}
	if err := run("--allow-ports", "22"); err == nil || !strings.Contains(err.Error(), "no hay observaciones") {
		t.Fatalf("inventario vacío debe fallar: %v", err)
	}
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	if err := runFindingsImport(c, []string{xml}); err != nil {
		t.Fatal(err)
	}
	if err := run("--allow-ports", "1-65535", "--strict"); err != nil {
		t.Fatalf("todo permitido y sin indeterminados: %v", err)
	}
}

func TestFindingsCheckStrictAndServiceConflicts(t *testing.T) {
	jsonOutput = false
	e, _ := findingsFixture(t)
	scan := func(name, ports string) string {
		path := filepath.Join(t.TempDir(), name)
		xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.30" addrtype="ipv4"/><ports>` + ports +
			`</ports></host><runstats><finished time="1700000000" exit="success"/></runstats></nmaprun>`
		if err := os.WriteFile(path, []byte(xml), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	port := func(id, state, product string) string {
		return `<port protocol="tcp" portid="` + id + `"><state state="` + state + `"/><service name="svc" product="` + product + `"/></port>`
	}
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	for _, file := range []string{
		scan("a.xml", port("22", "open", "A")+port("445", "open", "A")),
		scan("b.xml", port("22", "open", "B")+port("445", "closed", "A")),
	} {
		if err := runFindingsImport(c, []string{file}); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		cc := newFindingsCheckCommand()
		cc.Flags().String("engagement", e.Dir, "")
		return runSub(t, cc, args...)
	}
	// 22 abierto en ambos con banners distintos: infracción aun sin --strict.
	if out, err := run("--allow-ports", "80"); err == nil || !strings.Contains(out, "22/tcp") {
		t.Fatalf("22 abierto en todas las observaciones debe marcarse: %v\n%s", err, out)
	}
	// 445 abierto/cerrado: indeterminado; solo --strict falla.
	if out, err := run("--allow-ports", "22"); err != nil || !strings.Contains(out, "Indeterminados (no verificables): 1") {
		t.Fatalf("sin --strict: %v\n%s", err, out)
	}
	if _, err := run("--allow-ports", "22", "--strict"); err == nil || !strings.Contains(err.Error(), "--strict") {
		t.Fatalf("--strict debe fallar con indeterminados: %v", err)
	}
}

// checkScans importa un XML por cada cuerpo de <host> y devuelve un ejecutor de
// findings check sobre ese engagement. Los escaneos quedan en orden temporal.
func checkScans(t *testing.T, hostBodies ...string) func(args ...string) (string, error) {
	t.Helper()
	e, _ := findingsFixture(t)
	c, _ := commandIO("")
	c.Flags().String("engagement", e.Dir, "")
	for i, body := range hostBodies {
		xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.40" addrtype="ipv4"/>` + body +
			`</host><runstats><finished time="` + strconv.Itoa(1700000000+i*3600) + `" exit="success"/></runstats></nmaprun>`
		path := filepath.Join(t.TempDir(), "scan.xml")
		if err := os.WriteFile(path, []byte(xml), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runFindingsImport(c, []string{path}); err != nil {
			t.Fatal(err)
		}
	}
	return func(args ...string) (string, error) {
		cc := newFindingsCheckCommand()
		cc.Flags().String("engagement", e.Dir, "")
		return runSub(t, cc, args...)
	}
}

func TestFindingsCheckNeedsExaminedPorts(t *testing.T) {
	jsonOutput = false
	// Solo descubrimiento: no se examinó ningún puerto.
	run := checkScans(t, "")
	if _, err := run("--allow-ports", "none"); err == nil || !strings.Contains(err.Error(), "ningún puerto") {
		t.Fatalf("-sn no puede dar limpio: %v", err)
	}
	// Todo cerrado y resumido en extraports: sí se examinó y está limpio.
	run = checkScans(t, `<ports><extraports state="closed" count="1000"/></ports>`)
	if out, err := run("--allow-ports", "none", "--strict"); err != nil || !strings.Contains(out, "Fuera de la lista: 0") {
		t.Fatalf("host cerrado: %v\n%s", err, out)
	}
	// open|filtered resumido no descarta exposición.
	run = checkScans(t, `<ports><extraports state="open|filtered" count="1000"/></ports>`)
	if _, err := run("--allow-ports", "none"); err == nil {
		t.Fatal("extraports open|filtered no puede dar limpio")
	}
}

func TestFindingsCheckAmbiguousAndStalePorts(t *testing.T) {
	jsonOutput = false
	run := checkScans(t, `<ports><port protocol="udp" portid="161"><state state="open|filtered"/></port></ports>`)
	if out, err := run("--allow-ports", "none"); err != nil || !strings.Contains(out, "Indeterminados (no verificables): 1") {
		t.Fatalf("sin --strict: %v\n%s", err, out)
	}
	if _, err := run("--allow-ports", "none", "--strict"); err == nil {
		t.Fatal("--strict debe fallar con open|filtered")
	}
	run = checkScans(t,
		`<ports><port protocol="tcp" portid="6379"><state state="open"/></port></ports>`,
		`<ports><extraports state="closed" count="1000"/></ports>`)
	if out, err := run("--allow-ports", "none"); err == nil || !strings.Contains(out, "no re-observado") {
		t.Fatalf("puerto antiguo: sigue contando pero se avisa: %v\n%s", err, out)
	}
}

func TestAuditShowFullCommandAndError(t *testing.T) {
	jsonOutput = false
	e, _ := findingsFixture(t)
	output := "/srv/lab/artifacts/0123456789abcdef01234567-02.xml"
	appendAudit(t, e.Dir, map[string]any{"run_id": "0123456789abcdef01234567", "status": "failed",
		"command": []string{"nmap", "-sT", "-sV", "-n", "-oX", output, "192.0.2.5"}, "error": "exit status 1"})
	out, err := runSub(t, newAuditShowCommand(), e.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{output, "192.0.2.5", "error: exit status 1", "0123456789abcdef01234567 "} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en:\n%s", want, out)
		}
	}
	if out, err = runSub(t, newAuditShowCommand(), e.Dir, "--run", "otro"); err != nil || !strings.Contains(out, "Ninguna entrada coincide") {
		t.Fatalf("filtro sin resultados: %v\n%s", err, out)
	}
}

func TestEvidenceVerifyRejectsEmptyAuditFlag(t *testing.T) {
	for _, sub := range newEngagementEvidenceCommands() {
		if strings.HasPrefix(sub.Use, "verify") {
			if _, err := runSub(t, sub, "no-importa.zip", "--audit", ""); err == nil || !strings.Contains(err.Error(), "--audit") {
				t.Fatalf("--audit vacío debe fallar: %v", err)
			}
		}
	}
}

func TestVerifyFlagsRejectEmptyValues(t *testing.T) {
	for _, sub := range newEngagementEvidenceCommands() {
		if strings.HasPrefix(sub.Use, "verify") {
			if _, err := runSub(t, sub, "no-importa.zip", "--pubkey", ""); err == nil || !strings.Contains(err.Error(), "--pubkey") {
				t.Fatalf("--pubkey vacío debe fallar: %v", err)
			}
		}
	}
	e, _ := findingsFixture(t)
	for _, args := range [][]string{{"--expect-head", ""}, {"--expect-entries", "0"}} {
		verify, _, err := rootCmd.Find([]string{"engagement", "audit", "verify"})
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(args[0], "--")
		// El comando es el global del árbol: hay que devolver el flag a su estado.
		reset := func() {
			f := verify.Flags().Lookup(name)
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
		t.Cleanup(reset)
		if err := verify.Flags().Set(name, args[1]); err != nil {
			t.Fatal(err)
		}
		verify.SetContext(context.Background())
		if err := verify.RunE(verify, []string{e.Dir}); err == nil || !strings.Contains(err.Error(), args[0]) {
			t.Fatalf("%s=%q debe fallar: %v", args[0], args[1], err)
		}
		reset()
	}
}
