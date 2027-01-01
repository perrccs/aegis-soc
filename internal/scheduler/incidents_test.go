package scheduler

import (
	"strings"
	"testing"
	"time"

	"alya-soc/internal/queue"
	"alya-soc/internal/testutil"
	"alya-soc/pkg/config"
)

func TestIncidentBoundary(t *testing.T) {
	base := time.Now()
	event := func(id uint, source string, minute int) queue.Event {
		return queue.Event{ID: id, Source: source, Status: "pending", Type: "runtime-alert", SrcIP: "192.0.2.1", CreatedAt: base.Add(time.Duration(minute) * time.Minute)}
	}
	events := []queue.Event{event(4, "journal", 21), event(3, "host", 7), event(2, "journal", 10), event(1, "crowdsec", 0)}
	events[2].Status = "reviewed"
	hits := IndicatorSweep{Matches: map[uint]bool{1: true, 2: true}}
	got := correlate(events, hits, 10*time.Minute)
	if len(got) != 3 || !got[0].CrossSource || got[0].Matches != 2 || *got[0].Suggest != 1 || got[1].Playbook != "Runtime review" || got[2].Priority {
		t.Fatal(got)
	}
	events[2].VigilState = "reserved"
	if correlate(events, hits, 10*time.Minute)[0].Suggest != nil {
		t.Fatal("duplicate suggestion")
	}
}

func TestIncidentReportLocalOnly(t *testing.T) {
	q := testutil.Queue(t, t.TempDir()+"/events")
	s := New(q, &config.Config{})
	if _, err := q.Enqueue(queue.Event{Severity: "critical", Source: "host", Type: "runtime-alert", Status: "pending", Payload: "sensitive details"}); err != nil {
		t.Fatal(err)
	}
	s.monitor.checked = time.Now()
	s.monitor.services = "cached service status"
	s.reviewIncidents(t.Context())
	report, err := s.Assist(t.Context(), "check incidents", false)
	if err != nil || !strings.Contains(report, "cached service status") || !strings.Contains(report, "#0") || strings.Contains(report, "sensitive details") {
		t.Fatal(report, err)
	}
}
