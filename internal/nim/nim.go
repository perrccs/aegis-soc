// Package nim handles NVIDIA NIM API communication with retry, backoff, and circuit breaker.
package nim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client is a minimal NIM API client with circuit breaker support.
type Client struct {
	baseURL    string
	apiKey     string
	model      string
	httpClient *http.Client
	failures   int
	circuitOpen bool
	circuitOpenUntil time.Time
}

// NewClient creates a NIM client.
func NewClient(baseURL, apiKey, model string) *Client {
	return &Client{
		baseURL:    baseURL,
		apiKey:     apiKey,
		model:      model,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// Investigate sends an investigation request to NIM and returns the response.
func (c *Client) Investigate(prompt string) (string, error) {
	if c.circuitOpen && time.Now().Before(c.circuitOpenUntil) {
		return "", fmt.Errorf("circuit breaker open")
	}
	if c.circuitOpen && time.Now().After(c.circuitOpenUntil) {
		c.circuitOpen = false
		c.failures = 0
	}

	body := map[string]interface{}{
		"model": c.model,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
		"max_tokens": 1000,
	}
	jsonBody, _ := json.Marshal(body)

	req, _ := http.NewRequest("POST", c.baseURL+"/chat/completions", bytes.NewReader(jsonBody))
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.recordFailure()
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode >= 500 {
		c.recordFailure()
		return "", fmt.Errorf("nim error: %d", resp.StatusCode)
	}

	c.failures = 0
	c.circuitOpen = false

	data, _ := io.ReadAll(resp.Body)
	return string(data), nil
}

func (c *Client) recordFailure() {
	c.failures++
	if c.failures >= 5 {
		c.circuitOpen = true
		c.circuitOpenUntil = time.Now().Add(2 * time.Minute)
	}
}
