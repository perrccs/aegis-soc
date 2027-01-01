package scheduler

import (
	"os"
	"testing"
	"time"

	"alya-soc/internal/testutil"
	"alya-soc/pkg/config"
)

func TestSensorWatchdog(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ALYA_SENSOR_WATCHDOG", "")
	s := New(testutil.Queue(t, dir+"/queue"), &config.Config{ScanDuration: time.Minute})
	now := time.Unix(1000, 0)
	s.progress.LastScan = now
	if h := s.Readiness(now); !h.Ready || h.Sensors != nil {
		t.Fatal(h)
	}
	s.watchdogPath = dir + "/status"
	if s.Readiness(now).Ready {
		t.Fatal("missing timer passed")
	}
	for _, tc := range []struct{ body, state string }{
		{`{"checked":1000,"falco":"running","suricata":"paused"}`, "degraded"},
		{`{"checked":1000,"falco":"unhealthy","suricata":"running"}`, "degraded"},
		{`{"checked":1000,"falco":"private","suricata":"running"}`, "unavailable"},
		{`{"checked":819,"falco":"running","suricata":"running"}`, "stale"},
		{`{"checked":1001,"falco":"running","suricata":"running"}`, "stale"},
		{"{", "unavailable"},
		{`{"checked":1000,"falco":"running","suricata":"running"}`, "running"},
	} {
		if err := os.WriteFile(s.watchdogPath, []byte(tc.body), 0644); err != nil {
			t.Fatal(err)
		}
		h := s.Readiness(now)
		if h.Sensors.State != tc.state || h.Ready != (tc.state == "running") {
			t.Fatal(h, h.Sensors)
		}
	}
}
