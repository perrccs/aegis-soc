package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"aegis-soc/internal/guard"
	"aegis-soc/internal/queue"
)

type Vigil struct {
	endpoint, token, reader string
	client                  *http.Client
	record                  func(string) error
}

var caseID = regexp.MustCompile(`^case-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8}$`)
var identifier = regexp.MustCompile(`^[a-zA-Z0-9_:.@-]{1,128}$`)

func VigilFromEnv(record func(string) error) (*Vigil, error) {
	origin, path, reader := os.Getenv("AEGIS_VIGIL_URL"), os.Getenv("AEGIS_VIGIL_TOKEN_FILE"), os.Getenv("AEGIS_VIGIL_READER")
	if origin == "" && path == "" && reader == "" {
		return nil, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(origin, "?#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") || !identifier.MatchString(reader) || guard.Redact(reader) != reader {
		return nil, errors.New("set a Vigil origin and a human reader principal ID")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback() && ip.Zone() == "") {
		return nil, errors.New("Vigil requires HTTPS or numeric loopback HTTP")
	}
	token, err := guard.ReadSecret(path)
	if err != nil || !strings.HasPrefix(token, "vgl_api_") || len(token) < 16 {
		return nil, errors.New("set AEGIS_VIGIL_TOKEN_FILE to a private Vigil API token file")
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Vigil{u.Scheme + "://" + u.Host + "/api/v1/cases", token, reader, client, record}, nil
}

func (v *Vigil) create(ctx context.Context, e queue.Event) (id string, rejected bool) {
	priority := "medium"
	if e.Risk >= 80 {
		priority = "high"
	}
	// Construct from numeric fields only. Never forward webhook text or model output.
	body, _ := json.Marshal(map[string]any{
		"title":       fmt.Sprintf("AEGIS alert #%d · %s", e.ID, e.CreatedAt.UTC().Format(time.RFC3339Nano)),
		"description": fmt.Sprintf("Local risk score %d. Review evidence in the originating AEGIS console.", e.Risk),
		"finding_ids": []string{}, "priority": priority, "status": "open", "restricted": true, "readers": []string{v.reader},
	})
	req, err := http.NewRequestWithContext(ctx, "POST", v.endpoint, bytes.NewReader(body))
	if err != nil {
		return "", true
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+v.token)
	res, err := v.client.Do(req)
	if err != nil {
		return "", false
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 400, 401, 403, 404, 409, 422:
		return "", true
	case 200, 201:
	default:
		return "", false
	}
	var c struct {
		ID         string `json:"case_id"`
		Restricted bool
		Readers    []string
		Teams      []string `json:"reader_teams"`
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	if err != nil || len(data) > 65536 || json.Unmarshal(data, &c) != nil || !c.Restricted || !slices.Equal(c.Readers, []string{v.reader}) || len(c.Teams) != 0 || !caseID.MatchString(c.ID) || guard.Redact(c.ID, v.token) != c.ID {
		return "", false
	}
	return c.ID, false
}

func (v *Vigil) handoff(q *queue.Queue) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if v == nil || r.Header.Get("X-Aegis-Role") != "operator" || r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("X-Aegis-Vigil") != "1" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "Operator confirmation required.", 403)
			return
		}
		n, err := strconv.ParseUint(r.PathValue("id"), 10, strconv.IntSize)
		var body struct {
			Created time.Time `json:"created_at"`
			Confirm bool
		}
		b, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
		if err != nil || readErr != nil || json.Unmarshal(b, &body) != nil || !body.Confirm || body.Created.IsZero() {
			http.Error(w, "Invalid confirmation.", 400)
			return
		}
		if v.record(fmt.Sprintf("vigil.request.%d", n)) != nil {
			http.Error(w, "Audit unavailable.", 503)
			return
		}
		e, err := q.ChangeVigil(uint(n), body.Created, "reserved", "")
		if err != nil {
			http.Error(w, "Cannot reserve alert. Refresh and check Vigil.", 409)
			return
		}
		id, rejected := v.create(r.Context(), e)
		state := "linked"
		if rejected {
			state = ""
		}
		if id != "" || rejected {
			if _, err = q.ChangeVigil(e.ID, e.CreatedAt, state, id); err != nil {
				id = ""
				rejected = false
			}
		}
		outcome := "uncertain"
		if rejected {
			outcome = "rejected"
		} else if id != "" {
			outcome = "linked"
		}
		if v.record(fmt.Sprintf("vigil.%s.%d", outcome, n)) != nil {
			http.Error(w, "Audit unavailable. Check Vigil before retrying.", 503)
			return
		}
		if rejected {
			http.Error(w, "Vigil rejected the request. Check permissions and reader, then reopen the alert.", 502)
			return
		}
		if id == "" {
			http.Error(w, "Unconfirmed. Check Vigil for the alert and verify access. Resending is blocked.", 502)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"case_id": id})
	}
}
