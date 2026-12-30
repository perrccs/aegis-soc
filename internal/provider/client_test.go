package provider

import (
	"context"
	"encoding/json"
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
	c := NewClient("openai", srv.URL, secret, "mock")
	reply, err := c.Investigate(context.Background(), secret)
	if err != nil || strings.Contains(reply, secret) {
		t.Fatal("report redaction failed")
	}
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("redirect target was contacted")
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, err := NewClient("openai", redirect.URL, secret, "mock").Investigate(context.Background(), "test"); err == nil {
		t.Fatal("followed redirect")
	}
}

func TestProviderAdapters(t *testing.T) {
	for _, protocol := range []string{"openai", "anthropic", "local"} {
		t.Run(protocol, func(t *testing.T) {
			key := "private-test-value"
			if protocol == "local" {
				key = ""
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload struct {
					System, Model string
					Messages      []struct{ Role, Content string }
				}
				if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Model != "mock" {
					t.Error("invalid payload")
					return
				}
				auth := r.Header.Get("Authorization")
				api := r.Header.Get("X-Api-Key")
				if protocol == "anthropic" {
					if r.URL.Path != "/v1/messages" || api != key || auth != "" || r.Header.Get("anthropic-version") != "2023-06-01" || payload.System == "" || len(payload.Messages) != 1 || payload.Messages[0].Content != "review" {
						t.Error("invalid Messages request")
					}
					fmt.Fprint(w, `{"content":[{"type":"thinking","text":"excluded"},{"type":"text","text":"safe"}]}`)
				} else {
					want := ""
					if protocol == "openai" {
						want = "Bearer " + key
					}
					if r.URL.Path != "/v1/chat/completions" || auth != want || api != "" || len(payload.Messages) != 2 || payload.Messages[0].Role != "system" || payload.Messages[1].Content != "review" {
						t.Error("invalid completion request")
					}
					fmt.Fprint(w, `{"choices":[{"message":{"content":"safe"}}]}`)
				}
			}))
			defer srv.Close()
			c := NewClient(protocol, srv.URL+"/v1/", key, "mock")
			c.httpClient.Transport = srv.Client().Transport
			if out, err := c.Investigate(context.Background(), "review"); err != nil || out != "safe" {
				t.Fatal("unexpected response", err)
			}
		})
	}
}

func TestRejectOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"accepted"}}]}`, strings.Repeat(" ", 256<<10))
	}))
	defer srv.Close()
	if _, err := NewClient("local", srv.URL, "", "mock").Investigate(context.Background(), "review"); err == nil {
		t.Fatal("accepted oversized body")
	}
}
