package scheduler

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-soc/internal/host"
	"aegis-soc/internal/testutil"
	"aegis-soc/pkg/config"
)

func TestHostFindingsLocalOnly(t *testing.T) {
	t.Setenv("AEGIS_PROVIDER_DIR", "off")
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "q")
	q := testutil.Queue(t, path)
	s := New(q, c)
	f := host.Finding{Kind: "malware-detection", Cursor: "host:example", Count: 1}
	if err := s.storeHost(f); err != nil {
		t.Fatal(err)
	}
	q = testutil.Queue(t, path)
	s = New(q, c)
	if err := s.storeHost(f); err != nil {
		t.Fatal(err)
	}
	if s.storeHost(host.Finding{Kind: "unexpected", Count: 1}) == nil {
		t.Fatal("unknown event")
	}
	events, total := q.Latest(10)
	if total != 1 {
		t.Fatal("duplicate")
	}
	e := events[0]
	if e.Level != 1 || e.Source != "host" || e.SrcIP != "" || e.Severity != "critical" || e.Decision != "local_review" || s.HighRisk(e, time.Now()) || len(findings(events)) != 0 {
		t.Fatal(e)
	}
	if !strings.Contains(s.observe(t.Context(), "host", time.Now()), "malware-detection 1") {
		t.Fatal("missing agent observation")
	}
	if err := q.UpdateStatus(e.ID, "reviewed"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s.hostSummary(time.Now()), "malware-detection") {
		t.Fatal("reviewed finding included")
	}
}
