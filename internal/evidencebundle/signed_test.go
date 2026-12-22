package evidencebundle

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huaritex/blackarch-cli/internal/auditlog"
	"github.com/huaritex/blackarch-cli/internal/engagement"
	"github.com/huaritex/blackarch-cli/internal/findings"
	"github.com/huaritex/blackarch-cli/internal/signing"
)

func signedFixture(t *testing.T) (dir string, signer *signing.Signer, keyPath string) {
	t.Helper()
	ctx := context.Background()
	dir = filepath.Join(t.TempDir(), "lab")
	if _, err := engagement.Create(dir, engagement.Scope{Version: 1, Targets: []string{"127.0.0.1"}}, "auth"); err != nil {
		t.Fatal(err)
	}
	xml := `<nmaprun scanner="nmap"><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>`
	if _, err := findings.ImportNmap(ctx, dir, strings.NewReader(xml)); err != nil {
		t.Fatal(err)
	}
	l, err := auditlog.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Append(map[string]string{"status": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	keyPath = filepath.Join(t.TempDir(), "k", signing.KeyFile)
	if _, err := signing.GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	signer, err = signing.LoadSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return
}

// rewrite copia el ZIP aplicando mutate a cada entrada (nil = eliminar).
func rewrite(t *testing.T, src string, mutate func(name string, data []byte) []byte) string {
	t.Helper()
	r, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out := filepath.Join(t.TempDir(), "mut.zip")
	f, _ := os.Create(out)
	w := zip.NewWriter(f)
	for _, e := range r.File {
		rc, _ := e.Open()
		data, _ := io.ReadAll(rc)
		rc.Close()
		if nd := mutate(e.Name, data); nd != nil {
			ew, _ := w.Create(e.Name)
			_, _ = ew.Write(nd)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return out
}

func TestSignedExportVerifiesAndAnchorsAudit(t *testing.T) {
	ctx := context.Background()
	dir, signer, _ := signedFixture(t)
	path := filepath.Join(t.TempDir(), "b.zip")
	m, err := ExportSigned(ctx, dir, path, signer)
	if err != nil {
		t.Fatal(err)
	}
	if m.Audit == nil || m.Audit.Entries != 3 || len(m.Audit.Head) != 64 {
		t.Fatalf("ancla de auditoría: %+v", m.Audit)
	}
	res, err := VerifyWith(ctx, path, Options{TrustedKey: signer.Public(), RequireSignature: true})
	if err != nil || !res.Signed || !res.Trusted || res.KeyID != signing.KeyID(signer.Public()) {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// sin clave de confianza: firma válida pero no confiada
	res, err = VerifyWith(ctx, path, Options{})
	if err != nil || !res.Signed || res.Trusted {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if _, err := Verify(ctx, path); err != nil {
		t.Fatal(err)
	}
}

func TestSignedBundleRejectsTamperingAndWrongKey(t *testing.T) {
	ctx := context.Background()
	dir, signer, _ := signedFixture(t)
	path := filepath.Join(t.TempDir(), "b.zip")
	if _, err := ExportSigned(ctx, dir, path, signer); err != nil {
		t.Fatal(err)
	}
	// manifiesto alterado con la firma original
	tampered := rewrite(t, path, func(n string, d []byte) []byte {
		if n == manifestName {
			return []byte(strings.Replace(string(d), `"entries": 3`, `"entries": 2`, 1))
		}
		return d
	})
	if _, err := Verify(ctx, tampered); err == nil {
		t.Fatal("manifiesto alterado debe invalidar la firma")
	}
	// firma quitada: ok sin exigirla, falla si se exige
	stripped := rewrite(t, path, func(n string, d []byte) []byte {
		if n == signatureName {
			return nil
		}
		return d
	})
	if _, err := Verify(ctx, stripped); err != nil {
		t.Fatalf("sin firma sigue siendo íntegro: %v", err)
	}
	if _, err := VerifyWith(ctx, stripped, Options{RequireSignature: true}); err == nil {
		t.Fatal("RequireSignature debe fallar sin firma")
	}
	if _, err := VerifyWith(ctx, stripped, Options{TrustedKey: signer.Public()}); err == nil {
		t.Fatal("TrustedKey debe fallar sin firma")
	}
	// otra clave
	otherPath := filepath.Join(t.TempDir(), "o", signing.KeyFile)
	if _, err := signing.GenerateKey(otherPath); err != nil {
		t.Fatal(err)
	}
	other, _ := signing.LoadSigner(otherPath)
	if _, err := VerifyWith(ctx, path, Options{TrustedKey: other.Public()}); err == nil {
		t.Fatal("firmado por otra clave debe fallar con TrustedKey")
	}
	// atacante re-firma un manifiesto alterado con su propia clave: válido en sí, pero no confiado
	forged := rewrite(t, path, func(n string, d []byte) []byte {
		switch n {
		case manifestName:
			return []byte(strings.Replace(string(d), `"entries": 3`, `"entries": 2`, 1))
		case signatureName:
			return nil
		}
		return d
	})
	_ = forged
	res := signAfter(t, forged, other)
	if r, err := VerifyWith(ctx, res, Options{}); err != nil || r.Trusted {
		t.Fatalf("auto-firmado es consistente pero no confiado: %+v %v", r, err)
	}
	if _, err := VerifyWith(ctx, res, Options{TrustedKey: signer.Public()}); err == nil {
		t.Fatal("re-firmado por el atacante debe fallar contra la clave real")
	}
}

// signAfter añade manifest.sig firmando el manifest.json del ZIP con signer.
func signAfter(t *testing.T, src string, signer *signing.Signer) string {
	t.Helper()
	var manifest []byte
	_ = rewrite(t, src, func(n string, d []byte) []byte {
		if n == manifestName {
			manifest = d
		}
		return d
	})
	r, _ := zip.OpenReader(src)
	defer r.Close()
	out := filepath.Join(t.TempDir(), "forged.zip")
	f, _ := os.Create(out)
	w := zip.NewWriter(f)
	for _, e := range r.File {
		rc, _ := e.Open()
		d, _ := io.ReadAll(rc)
		rc.Close()
		ew, _ := w.Create(e.Name)
		_, _ = ew.Write(d)
	}
	sig := signer.Sign(manifest)
	ew, _ := w.Create(signatureName)
	_, _ = ew.Write([]byte(`{"alg":"` + sig.Alg + `","key_id":"` + sig.KeyID + `","public_key":"` + sig.PublicKey + `","signature":"` + sig.Signature + `"}`))
	_ = w.Close()
	f.Close()
	return out
}

func TestExportRefusesBrokenAuditChain(t *testing.T) {
	dir, signer, _ := signedFixture(t)
	p := filepath.Join(dir, "audit.jsonl")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), `"status":"x"`, `"status":"y"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportSigned(context.Background(), dir, filepath.Join(t.TempDir(), "b.zip"), signer); err == nil {
		t.Fatal("auditoría rota: no debe exportar")
	}
}
