package scheduler

import (
	"io"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"alya-soc/internal/queue"
)

// ReviewLimit keeps retrospective matches and the console on the same bounded history.
const ReviewLimit = 5000

// Published sweeps are immutable. Never expose the list itself or file errors.
type IndicatorSweep struct {
	scanned map[uint]bool
	State   string        `json:"state"`
	Checked time.Time     `json:"checked"`
	Count   int           `json:"count"`
	Matches map[uint]bool `json:"matches,omitempty"`
}

func (s *Scheduler) Indicators(events []queue.Event) IndicatorSweep {
	if s == nil || s.cfg.IndicatorFile == "" {
		return IndicatorSweep{State: "off"}
	}
	s.progressMu.RLock()
	defer s.progressMu.RUnlock()
	if s.sweep.State == "" {
		return IndicatorSweep{State: "waiting"}
	}
	// Alerts can roll out of the console before the next scheduled scan.
	// Only report results for IDs shared by both snapshots.
	view := IndicatorSweep{State: s.sweep.State, Checked: s.sweep.Checked}
	if view.State == "checked" {
		view.Matches = make(map[uint]bool)
		for _, e := range events {
			if s.sweep.scanned[e.ID] {
				view.Count++
			}
			if s.sweep.Matches[e.ID] {
				view.Matches[e.ID] = true
			}
		}
	}
	return view
}

func (s *Scheduler) scanIndicators() {
	if s.cfg.IndicatorFile == "" {
		return
	}
	s.phase("Checking past alerts against local indicators")
	events, _ := s.q.Latest(ReviewLimit)
	result := checkIndicators(s.cfg.IndicatorFile, events)
	s.progressMu.Lock()
	s.sweep = result
	s.progressMu.Unlock()
}

func checkIndicators(path string, events []queue.Event) IndicatorSweep {
	fail := IndicatorSweep{State: "unavailable", Checked: time.Now().UTC()}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fail
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return fail
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return fail
	}
	ips := map[netip.Addr]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, err := netip.ParseAddr(line)
		if err != nil || ip.Zone() != "" {
			return fail
		}
		ips[ip.Unmap()] = true
	}
	if len(ips) == 0 {
		return fail
	}
	out := IndicatorSweep{scanned: map[uint]bool{}, State: "checked", Checked: fail.Checked, Matches: map[uint]bool{}}
	for _, e := range events {
		if e.Source == "host" {
			continue
		}
		if ip, err := netip.ParseAddr(e.SrcIP); err == nil && ip.Zone() == "" {
			out.scanned[e.ID] = true
			out.Count++
			if ips[ip.Unmap()] {
				out.Matches[e.ID] = true
			}
		}
	}
	return out
}
