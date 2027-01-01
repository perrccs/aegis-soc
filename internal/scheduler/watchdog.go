package scheduler

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

type Sensors struct {
	Checked  int64  `json:"checked"`
	Falco    string `json:"falco"`
	Suricata string `json:"suricata"`
	State    string `json:"state"`
}

func knownState(value string) bool {
	switch value {
	case "running", "paused", "exited", "restarting", "dead", "created", "starting", "unhealthy", "unexpected", "unavailable":
		return true
	}
	return false
}

// Only accept a bounded, fresh snapshot. A dead timer must not leave a green status.
func sensorStatus(path string, now time.Time) *Sensors {
	if path == "" {
		return nil
	}
	missing := &Sensors{State: "unavailable"}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return missing
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return missing
	}
	data, err := io.ReadAll(io.LimitReader(f, 1025))
	var state Sensors
	if err != nil || len(data) > 1024 || json.Unmarshal(data, &state) != nil || state.Checked <= 0 || !knownState(state.Falco) || !knownState(state.Suricata) {
		return missing
	}
	age := now.Unix() - state.Checked
	switch {
	case age < 0 || age > 180:
		return &Sensors{State: "stale"}
	case state.Falco != "running" || state.Suricata != "running":
		state.State = "degraded"
	default:
		state.State = "running"
	}
	return &state
}
func (s *Sensors) summary() string {
	if s == nil {
		return "Managed sensor watchdog is off."
	}
	if s.Checked == 0 {
		return "Sensor watchdog " + s.State + ". Check alya-watchdog.timer and its service log."
	}
	return fmt.Sprintf("Managed containers at %s · Falco %s · Suricata %s", stamp(time.Unix(s.Checked, 0)), s.Falco, s.Suricata)
}
