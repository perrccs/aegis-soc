package config

import (
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"aegis-soc/internal/guard"
)

func (c *Config) HasProvider() bool {
	return c.ModelKey != "" || c.Protocol == "local"
}

// loadProvider reads one self-contained profile outside the checkout. No
// credential or endpoint is inherited from the legacy NVIDIA configuration.
func (c *Config) loadProvider(dir string) error {
	for _, name := range []string{"NIM_API_KEY", "NIM_API_KEY_FILE", "NIM_MODEL", "NIM_BASE_URL"} {
		if os.Getenv(name) != "" {
			return errors.New("unset NIM variables before selecting AEGIS_PROVIDER_DIR")
		}
	}
	info, err := os.Lstat(filepath.Clean(dir))
	if err != nil || !filepath.IsAbs(dir) || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("AEGIS_PROVIDER_DIR must be an absolute, owner-only directory")
	}
	for name, dst := range map[string]*string{"protocol": &c.Protocol, "base-url": &c.ModelURL, "model": &c.Model} {
		*dst, err = guard.ReadSecret(filepath.Join(dir, name))
		if err != nil {
			return errors.New("missing or unsafe provider file: " + name)
		}
	}
	c.ModelURL = strings.TrimRight(c.ModelURL, "/")
	u, err := url.Parse(c.ModelURL)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(c.ModelURL, "?#%\\") || guard.Redact(c.ModelURL) != c.ModelURL {
		return errors.New("invalid provider base URL")
	}
	keyFile := filepath.Join(dir, "key")
	switch c.Protocol {
	case "local":
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("local inference requires a numeric loopback address")
		}
		if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
			return errors.New("local profile must not contain a key")
		}
	case "openai", "anthropic":
		if u.Scheme != "https" {
			return errors.New("remote providers require HTTPS")
		}
		c.ModelKey, err = guard.ReadSecret(keyFile)
		if err != nil || strings.Contains(c.ModelKey, "nvapi-") || strings.Contains(c.ModelURL, c.ModelKey) {
			return errors.New("invalid provider key; use a dedicated key file and keep NVIDIA credentials in NIM_API_KEY_FILE")
		}
	default:
		return errors.New("provider protocol must be openai, anthropic or local")
	}
	return nil
}
