// Package guard implements local credential, access and audit controls.
package guard

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var token = regexp.MustCompile(`(?i)(?:vgl_api_|nvapi-|sk-|AIza|gsk_|hf_|gh[pousr]_|github_pat_)[a-z0-9_.=-]{8,}|(?:bearer|basic)[ \t]+[a-z0-9+/_=.:-]{8,}`)

// Withhold the whole field for structured credentials. A quoted value or
// multiline private key can extend well beyond its first whitespace.
var credentialField = regexp.MustCompile(`(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token)["']?\s*[:=]\s*\S|\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)

// Redact exact configured secrets and common token formats in untrusted text.
func Redact(s string, secrets ...string) string {
	if credentialField.MatchString(s) {
		return "[redacted]"
	}
	for _, v := range secrets {
		if v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return token.ReplaceAllString(s, "[redacted]")
}

// ReadSecret rejects links, device files and credentials exposed to other users.
func ReadSecret(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", errors.New("credential must be an owner-only regular file (0400 or 0600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	v := strings.TrimSpace(string(data))
	if err != nil || len(data) > 4096 || v == "" || strings.ContainsAny(v, " \t\r\n") {
		return "", errors.New("invalid credential file")
	}
	return v, nil
}

func credential(dir, name string) (string, error) {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		var b [32]byte
		rand.Read(b[:])
		_, err = fmt.Fprintln(f, hex.EncodeToString(b[:]))
		closeErr := f.Close()
		if err != nil {
			return "", err
		}
		if closeErr != nil {
			return "", closeErr
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	v, err := ReadSecret(path)
	if err != nil {
		return "", err
	}
	if len(v) < 32 {
		return "", fmt.Errorf("credential too short: %s", name)
	}
	return v, nil
}
