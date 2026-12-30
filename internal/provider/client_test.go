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

func TestAdditionalProtocols(t *testing.T) {
	for _, tc := range []struct {
		protocol, path, auth, reply string
		fields                      []string
	}{
		{"responses", "/responses", "Authorization", `{"output":[{"type":"reasoning","content":[{"type":"output_text","text":"hidden"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"safe"}]}]}`, []string{`"store":false`, `"max_output_tokens":512`, `"input":"review"`, `"instructions":`}},
		{"gemini", "/models/mock:generateContent", "X-Goog-Api-Key", `{"candidates":[{"content":{"parts":[{"thought":true,"text":"hidden"},{"text":"safe"}]}},{"content":{"parts":[{"text":"ignored"}]}}]}`, []string{`"maxOutputTokens":512`, `"systemInstruction":`, `"text":"review"`}},
		{"azure", "/chat/completions", "Api-Key", `{"choices":[{"message":{"content":"safe"}}]}`, []string{`"max_tokens":512`, `"role":"system"`, `"content":"review"`}},
		{"ollama", "/chat", "", `{"message":{"content":"safe","thinking":"hidden"}}`, []string{`"num_predict":512`, `"stream":false`, `"role":"system"`, `"content":"review"`}},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			const secret = "synthetic-provider-credential"
			key := secret
			if tc.auth == "" {
				key = ""
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, _ := io.ReadAll(r.Body)
				if !json.Valid(data) || r.Method != "POST" || r.URL.RequestURI() != "/api"+tc.path || strings.Contains(string(data), secret) {
					t.Error("incorrect request")
				}
				for _, f := range tc.fields {
					if !strings.Contains(string(data), f) {
						t.Errorf("missing field %s", f)
					}
				}
				for _, header := range []string{"Authorization", "X-Goog-Api-Key", "Api-Key", "X-Api-Key"} {
					want := ""
					if header == tc.auth {
						want = key
						if header == "Authorization" {
							want = "Bearer " + key
						}
					}
					if r.Header.Get(header) != want {
						t.Errorf("incorrect %s", header)
					}
				}
				fmt.Fprint(w, tc.reply)
			}))
			defer srv.Close()
			c := NewClient(tc.protocol, srv.URL+"/api", key, "mock")
			c.httpClient.Transport = srv.Client().Transport
			if got, err := c.Investigate(context.Background(), "review"); got != "safe" || err != nil {
				t.Fatalf("unexpected output %v", err)
			}
		})
	}
}

func TestRejectErrorEnvelope(t *testing.T) {
	if _, err := decodeText("ollama", []byte(`{"error":"failure","message":{"content":"not a valid reply"}}`)); err == nil {
		t.Fatal("accepted provider error")
	}
}
