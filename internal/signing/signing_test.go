package signing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T) (string, *Signer) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cfg", KeyFile)
	if _, err := GenerateKey(p); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(p)
	if err != nil {
		t.Fatal(err)
	}
	return p, s
}

func TestSignVerifyRoundTripAndTamper(t *testing.T) {
	p, s := newKey(t)
	msg := []byte(`{"schema":1}`)
	sig := s.Sign(msg)
	pub, err := sig.Verify(msg)
	if err != nil || KeyID(pub) != sig.KeyID {
		t.Fatalf("%v", err)
	}
	if _, err := sig.Verify([]byte(`{"schema":2}`)); err == nil {
		t.Fatal("contenido alterado debe fallar")
	}
	bad := sig
	bad.KeyID = strings.Repeat("0", 64)
	if _, err := bad.Verify(msg); err == nil {
		t.Fatal("key_id falso debe fallar")
	}
	fromFile, err := LoadPublic(PublicPath(p))
	if err != nil || KeyID(fromFile) != sig.KeyID {
		t.Fatalf("la pública del archivo debe coincidir: %v", err)
	}
	_, other := newKey(t)
	forged := other.Sign(msg)
	forged.KeyID, forged.PublicKey = sig.KeyID, sig.PublicKey
	if _, err := forged.Verify(msg); err == nil {
		t.Fatal("firma de otra clave con identidad ajena debe fallar")
	}
}

func TestKeyFilePermissionsAndNoOverwrite(t *testing.T) {
	p, _ := newKey(t)
	info, _ := os.Stat(p)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %v", info.Mode().Perm())
	}
	if _, err := GenerateKey(p); err == nil {
		t.Fatal("no debe sobrescribir una clave existente")
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(p); err == nil {
		t.Fatal("clave legible por otros debe rechazarse")
	}
	_ = os.Chmod(p, 0o600)
	link := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(link); err == nil {
		t.Fatal("un enlace simbólico debe rechazarse")
	}
	if _, err := LoadSigner(filepath.Join(t.TempDir(), "no.key")); err == nil || !strings.Contains(err.Error(), "keys init") {
		t.Fatalf("clave ausente debe guiar al usuario: %v", err)
	}
}
