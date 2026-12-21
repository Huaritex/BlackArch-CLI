// Package engagement stores the explicit authorization and network scope of an engagement.
package engagement

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const maxDocumentSize = 1 << 20

// Scope deliberately accepts only literal addresses and CIDRs. DNS, URLs,
// nmap ranges and options are not scope expressions.
type Scope struct {
	Version int      `json:"version"`
	Targets []string `json:"targets"`
	Exclude []string `json:"exclude,omitempty"`
}

type Engagement struct {
	Dir           string `json:"directory"`
	Scope         Scope  `json:"scope"`
	Authorization string `json:"authorization"`
}

func prefix(value string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(value); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("dirección no admitida: %q", value)
		}
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(value)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("se requiere IP o CIDR literal: %q", value)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("CIDR debe indicar la dirección de red: %q", value)
	}
	return p, nil
}

func (s Scope) Validate() error {
	if s.Version != 1 {
		return errors.New("scope: version debe ser 1")
	}
	if len(s.Targets) == 0 {
		return errors.New("scope: targets no puede estar vacío")
	}
	for _, values := range [][]string{s.Targets, s.Exclude} {
		for _, value := range values {
			if _, err := prefix(value); err != nil {
				return fmt.Errorf("scope: %w", err)
			}
		}
	}
	return nil
}

// Allows fails closed for unknown syntax, incomplete containment or any excluded overlap.
func (s Scope) Allows(target string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	requested, err := prefix(target)
	if err != nil {
		return err
	}
	allowed := false
	for _, entry := range s.Targets {
		p, _ := prefix(entry)
		if p.Bits() <= requested.Bits() && p.Contains(requested.Addr()) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("objetivo %q fuera del alcance", target)
	}
	for _, entry := range s.Exclude {
		p, _ := prefix(entry)
		if p.Overlaps(requested) {
			return fmt.Errorf("objetivo %q intersecta exclusión %q", target, entry)
		}
	}
	return nil
}

// ParseScope rejects unknown fields, trailing JSON, oversized input and invalid scope.
func ParseScope(r io.Reader) (Scope, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDocumentSize+1))
	if err != nil {
		return Scope{}, err
	}
	if len(data) > maxDocumentSize {
		return Scope{}, errors.New("scope demasiado grande")
	}
	// Reject duplicate keys rather than silently letting the last declaration win.
	keys := json.NewDecoder(bytes.NewReader(data))
	token, err := keys.Token()
	if err != nil || token != json.Delim('{') {
		return Scope{}, errors.New("scope debe ser un objeto JSON")
	}
	seen := map[string]bool{}
	for keys.More() {
		token, err := keys.Token()
		if err != nil {
			return Scope{}, err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return Scope{}, errors.New("scope contiene claves duplicadas")
		}
		switch key {
		case "version", "targets", "exclude":
		default:
			return Scope{}, fmt.Errorf("campo scope desconocido: %q", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := keys.Decode(&value); err != nil {
			return Scope{}, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var scope Scope
	if err := dec.Decode(&scope); err != nil {
		return Scope{}, fmt.Errorf("leer scope: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return Scope{}, errors.New("scope contiene datos adicionales")
	}
	return scope, scope.Validate()
}

func privateRegular(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s debe ser un archivo regular privado (0600)", path)
	}
	return nil
}

func privateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s debe ser un directorio privado (0700)", path)
	}
	return nil
}

// Create creates a new directory; existing engagements are never overwritten.
func Create(dir string, scope Scope, authorization string) (*Engagement, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	authorization = strings.TrimSpace(authorization)
	if authorization == "" || len(authorization) >= maxDocumentSize {
		return nil, errors.New("se requiere una nota de autorización no vacía (máximo 1 MiB)")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(absolute, 0700); err != nil {
		return nil, fmt.Errorf("crear engagement: %w", err)
	}
	// Keep a partial directory on IO errors so an operator can inspect it; never overwrite it.
	data, err := json.MarshalIndent(scope, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(absolute, "scope.json"), append(data, '\n')); err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(absolute, "AUTHORIZATION.md"), []byte(authorization+"\n")); err != nil {
		return nil, err
	}
	if err := os.Mkdir(filepath.Join(absolute, "artifacts"), 0700); err != nil {
		return nil, err
	}
	return &Engagement{Dir: absolute, Scope: scope, Authorization: authorization}, nil
}

func writeNew(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func Load(dir string) (*Engagement, error) {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := privateDir(absolute); err != nil {
		return nil, err
	}
	if err := privateDir(filepath.Join(absolute, "artifacts")); err != nil {
		return nil, err
	}
	scopePath := filepath.Join(absolute, "scope.json")
	if err := privateRegular(scopePath); err != nil {
		return nil, err
	}
	file, err := os.Open(scopePath)
	if err != nil {
		return nil, err
	}
	scope, parseErr := ParseScope(file)
	closeErr := file.Close()
	if parseErr != nil {
		return nil, parseErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	notePath := filepath.Join(absolute, "AUTHORIZATION.md")
	if err := privateRegular(notePath); err != nil {
		return nil, err
	}
	file, err = os.Open(notePath)
	if err != nil {
		return nil, err
	}
	note, readErr := io.ReadAll(io.LimitReader(file, maxDocumentSize+1))
	closeErr = file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	authorization := strings.TrimSpace(string(note))
	if authorization == "" || len(note) > maxDocumentSize {
		return nil, errors.New("nota de autorización vacía o demasiado grande")
	}
	return &Engagement{Dir: absolute, Scope: scope, Authorization: authorization}, nil
}
