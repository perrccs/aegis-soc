package guard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAccessAndAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	a, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("forwarded credentials")
		}
		w.WriteHeader(204)
	})
	for _, tc := range []struct {
		user, pass, method string
		code               int
	}{
		{"", "", "GET", 401}, {"operator", a.viewer, "POST", 401}, {"viewer", a.viewer, "POST", 403}, {"viewer", a.viewer, "GET", 204}, {"operator", a.operator, "POST", 204},
	} {
		r := httptest.NewRequest(tc.method, "/", nil)
		r.SetBasicAuth(tc.user, tc.pass)
		w := httptest.NewRecorder()
		a.Console(next).ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("role %s got %d", tc.user, w.Code)
		}
	}
	post := func(bearer, ts, sig, body string) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+bearer)
		r.Header.Set("X-Aegis-Timestamp", ts)
		r.Header.Set("X-Aegis-Signature", sig)
		w := httptest.NewRecorder()
		a.Webhook(next).ServeHTTP(w, r)
		return w.Code
	}
	if post("", "", "", "") != 401 || post(a.webhook, "", "", "") != 204 {
		t.Fatal("bearer checks")
	}
	a.signed = true
	sign := func(ts string) string {
		m := hmac.New(sha256.New, []byte(a.webhook))
		m.Write([]byte(ts + ".{}"))
		return hex.EncodeToString(m.Sum(nil))
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	if post(a.webhook, "", "", "") != 401 || post("", "1", sign("1"), "{}") != 401 || post("", ts, sign(ts), "[]") != 401 || post("", ts, sign(ts), "{}") != 204 || post("", ts, sign(ts), "{}") != 401 {
		t.Fatal("signature validation")
	}
	// Keep live signatures even when full. Only fresh authenticated
	// requests should see a transient overload response.
	for i := 1; i < maxSignatures; i++ {
		a.seen[strconv.Itoa(i)] = time.Now().Add(time.Minute)
	}
	nextTS := strconv.FormatInt(time.Now().Unix()+1, 10)
	if post("", ts, sign(ts), "{}") != 401 || post("", nextTS, "invalid", "{}") != 401 || post("", nextTS, sign(nextTS), "{}") != 503 {
		t.Fatal("signature capacity handling")
	}
	a.seen["1"] = time.Now().Add(-time.Second)
	if post("", nextTS, sign(nextTS), "{}") != 204 || post("", ts, sign(ts), "{}") != 401 {
		t.Fatal("expiry did not recover safely")
	}
	a.Close()
	log, err := os.ReadFile(path + ".audit")
	if err != nil || a.ContainsSecret(string(log)) {
		t.Fatal("audit confidentiality")
	}
	b, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	log[0] ^= 1
	if err := os.WriteFile(path+".audit", log, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, false); err == nil {
		t.Fatal("accepted modified audit file")
	}
}
