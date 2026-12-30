package guard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Access holds independent credentials for the two roles, sender and audit log.
type Access struct {
	operator, viewer, webhook string
	signed                    bool
	mu                        sync.Mutex
	seen                      map[string]time.Time
	audit                     *auditLog
}

func Open(path string, signed bool) (*Access, error) {
	dir := path + ".access"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("access directory must be private and owner-controlled")
	}
	a := &Access{signed: signed, seen: make(map[string]time.Time)}
	var key string
	for name, dest := range map[string]*string{"operator": &a.operator, "viewer": &a.viewer, "webhook": &a.webhook, "audit-key": &key} {
		*dest, err = credential(dir, name)
		if err != nil {
			return nil, err
		}
	}
	distinct := map[string]bool{a.operator: true, a.viewer: true, a.webhook: true, key: true}
	if len(distinct) != 4 {
		return nil, errors.New("access credentials must be distinct")
	}
	a.audit, err = openAudit(path+".audit", key)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *Access) Close() error               { return a.audit.file.Close() }
func (a *Access) Record(action string) error { return a.audit.append(action) }
func (a *Access) ContainsSecret(value string) bool {
	return value != Redact(value, a.operator, a.viewer, a.webhook, a.audit.key)
}

func (a *Access) Console(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		user, password, ok := r.BasicAuth()
		valid := user == "viewer" && hmac.Equal([]byte(password), []byte(a.viewer)) || user == "operator" && hmac.Equal([]byte(password), []byte(a.operator))
		if !ok || !valid {
			w.Header().Set("WWW-Authenticate", `Basic realm="AEGIS local"`)
			http.Error(w, "Sign in required.", 401)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if user != "operator" {
				http.Error(w, "Operator access required.", 403)
				return
			}
		}
		r.Header.Set("X-Aegis-Role", user)
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r)
	})
}

func (a *Access) Webhook(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		if !a.signed {
			if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.webhook)) {
				http.Error(w, "Unauthorized", 401)
				return
			}
		} else {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			if err != nil {
				http.Error(w, "Invalid request", 413)
				return
			}
			if err := a.verify(r.Header.Get("X-Aegis-Timestamp"), r.Header.Get("X-Aegis-Signature"), body, time.Now()); err != nil {
				if errors.Is(err, errReplayFull) {
					http.Error(w, "Signature cache busy", http.StatusServiceUnavailable)
					return
				}
				http.Error(w, "Unauthorized", 401)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		r.Header.Del("Authorization")
		if a.Record("webhook.authenticated") != nil {
			http.Error(w, "Audit unavailable", 503)
			return
		}
		next.ServeHTTP(w, r)
	})
}

const maxSignatures = 10000

var errReplayFull = errors.New("signature cache full")
var errSignature = errors.New("invalid or repeated signature")

func (a *Access) verify(timestamp, signature string, body []byte, now time.Time) error {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || ts < now.Unix()-300 || ts > now.Unix()+300 {
		return errSignature
	}
	mac := hmac.New(sha256.New, []byte(a.webhook))
	io.WriteString(mac, timestamp+".")
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(signature)) {
		return errSignature
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.seen {
		if !now.Before(t) {
			delete(a.seen, k)
		}
	}
	if _, exists := a.seen[expected]; exists {
		return errSignature
	}
	if len(a.seen) >= maxSignatures {
		return errReplayFull
	}
	a.seen[expected] = time.Unix(ts+301, 0)
	return nil
}
