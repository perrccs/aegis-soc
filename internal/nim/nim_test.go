package nim

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNoCredentialInPromptOrReport(t *testing.T) {
	const secret = "nvapi-synthetic-test-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing auth")
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), secret) {
			t.Error("credential sent in prompt")
		}
		fmt.Fprintf(w, `{"choices":[{"message":{"content":"%s"}}]}`, secret)
	}))
	defer srv.Close()
	c := NewClient(srv.URL, secret, "mock")
	reply, err := c.Investigate(context.Background(), secret)
	if err != nil || strings.Contains(reply, secret) {
		t.Fatal("report redaction failed")
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, err := NewClient(redirect.URL, secret, "mock").Investigate(context.Background(), "test"); err == nil {
		t.Fatal("followed redirect")
	}
}
