package scheduler

import (
	"alya-soc/internal/queue"
	"net/netip"
	"time"
)

// Incident is a derived view. Its ID is the earliest event in this snapshot,
// never a durable case number or a target for a write.
type Incident struct {
	ID          uint   `json:"id"`
	Events      []uint `json:"events"`
	CrossSource bool   `json:"cross_source"`
	Matches     int    `json:"matches"`
	Priority    bool   `json:"priority"`
	Suggest     *uint  `json:"suggest,omitempty"`
	Playbook    string `json:"playbook"`
}

func (s *Scheduler) Incidents(events []queue.Event, sweep IndicatorSweep) []*Incident {
	window := 10 * time.Minute
	if s != nil && s.cfg.Activation.WindowDuration > 0 {
		window = s.cfg.Activation.WindowDuration
	}
	return correlate(events, sweep, window)
}

// Walk oldest to newest. Only adjacent receipts within the configured gap
// can join. Host-only signals cannot be attributed to a remote address.
func correlate(events []queue.Event, sweep IndicatorSweep, window time.Duration) []*Incident {
	type chain struct {
		incident *Incident
		last     time.Time
		source   string
		exported bool
		weight   int
	}
	active := map[string]*chain{}
	out := make([]*Incident, 0)
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		key := ""
		if e.Source == "host" && e.Type != "" {
			key = "host/" + e.Type
		} else if ip, err := netip.ParseAddr(e.SrcIP); err == nil && ip.Zone() == "" && e.Source != "host" {
			key = ip.Unmap().String()
		}
		c := active[key]
		if key == "" || c == nil || e.CreatedAt.Before(c.last) || e.CreatedAt.Sub(c.last) > window {
			c = &chain{incident: &Incident{ID: e.ID}, source: e.Source}
			active[key] = c
			out = append(out, c.incident)
		}
		c.last = e.CreatedAt
		a := c.incident
		a.Events = append(a.Events, e.ID)
		a.CrossSource = a.CrossSource || e.Source != c.source
		weight := 0
		if sweep.Matches[e.ID] {
			a.Matches++
			weight++
		}
		if e.Severity == "critical" || e.Decision == "flagged" {
			weight += 2
		}
		a.Priority = a.Priority || weight > 0
		c.exported = c.exported || e.VigilState != "" || e.VigilCase != ""
		if c.exported {
			a.Suggest = nil
		} else if weight > 0 && weight >= c.weight && e.Status == "pending" {
			c.weight = weight
			id := e.ID
			a.Suggest = &id
		}
		switch {
		case e.Source == "host":
			a.Playbook = "Host review"
			switch e.Type {
			case "runtime-alert":
				a.Playbook = "Runtime review"
			case "network-alert":
				a.Playbook = "Network review"
			case "malware-detection":
				a.Playbook = "Malware review"
			}
		case a.CrossSource:
			a.Playbook = "Cross-source review"
		case e.Source == "journal":
			a.Playbook = "Sign-in review"
		default:
			a.Playbook = "Source review"
		}
	}
	return out
}
