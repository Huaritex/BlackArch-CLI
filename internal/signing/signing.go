// Package signing firma y verifica paquetes con ed25519 (stdlib de Go).
//
// Modelo de confianza: una firma solo prueba que quien tiene la clave privada
// emitió ese contenido. Quién es esa persona lo decide el verificador al
// comparar la huella (KeyID) con una clave pública que ya conocía por otra vía.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// context separa dominios: una firma de paquete no sirve para otro uso.
const domain = "blackarch-cli evidence bundle v1\n"

// KeyFile y PubFile son los nombres por defecto dentro del directorio de configuración.
const (
	KeyFile = "signing.key"
	PubFile = "signing.pub"
)

// DefaultKeyPath devuelve ~/.config/blackarch-cli/signing.key.
func DefaultKeyPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("signing: directorio de configuración: %w", err)
	}
	return filepath.Join(dir, "blackarch-cli", KeyFile), nil
}

// PublicPath es la ruta de la clave pública que acompaña a keyPath.
func PublicPath(keyPath string) string {
	return filepath.Join(filepath.Dir(keyPath), PubFile)
}

// KeyID es el SHA-256 hexadecimal de la clave pública en bruto.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// GenerateKey crea un par de claves nuevo. Nunca sobrescribe: si alguno de
// los dos archivos existe, falla. La privada queda 0600 en un directorio 0700.
func GenerateKey(keyPath string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	if err := writeExclusive(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return nil, err
	}
	if err := writeExclusive(PublicPath(keyPath), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		_ = os.Remove(keyPath)
		return nil, err
	}
	return pub, nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("signing: %s ya existe; no se sobrescribe", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Signer firma con una clave privada cargada.
type Signer struct {
	priv ed25519.PrivateKey
}

// LoadSigner lee la clave privada exigiendo un archivo regular, no enlace,
// sin permisos para grupo ni otros.
func LoadSigner(path string) (*Signer, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("signing: no hay clave en %s; créala con \"blackarch-cli keys init\"", path)
		}
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signing: %s debe ser un archivo regular con permisos 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("signing: clave privada con formato inválido")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing: leer clave privada: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing: la clave no es ed25519")
	}
	return &Signer{priv: priv}, nil
}

func (s *Signer) Public() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }

// Signature acompaña a un paquete (se guarda como manifest.sig).
type Signature struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64 de la clave en bruto
	Signature string `json:"signature"`  // base64
}

// Sign firma message (con separación de dominio).
func (s *Signer) Sign(message []byte) Signature {
	pub := s.Public()
	return Signature{
		Alg:       "ed25519",
		KeyID:     KeyID(pub),
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, append([]byte(domain), message...))),
	}
}

// Verify comprueba la firma con la clave que ella misma declara y devuelve esa
// clave. El llamador debe decidir si la confía (ver Trusted).
func (sig Signature) Verify(message []byte) (ed25519.PublicKey, error) {
	if sig.Alg != "ed25519" {
		return nil, fmt.Errorf("signing: algoritmo no admitido %q", sig.Alg)
	}
	pub, err := base64.StdEncoding.DecodeString(sig.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("signing: clave pública inválida en la firma")
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, errors.New("signing: firma inválida")
	}
	if KeyID(pub) != sig.KeyID {
		return nil, errors.New("signing: key_id no corresponde a la clave pública")
	}
	if !ed25519.Verify(pub, append([]byte(domain), message...), raw) {
		return nil, errors.New("signing: la firma NO coincide con el contenido")
	}
	return pub, nil
}

// LoadPublic lee una clave pública PEM (como la que escribe GenerateKey).
func LoadPublic(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("signing: clave pública con formato inválido")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing: la clave pública no es ed25519")
	}
	return pub, nil
}
