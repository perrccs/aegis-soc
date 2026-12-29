package scheduler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"time"

	"aegis-soc/internal/policy"
	"aegis-soc/internal/queue"
	"aegis-soc/pkg/metrics"
)

var sshAuth = regexp.MustCompile(`^(Failed|Accepted) (password|publickey|keyboard-interactive/pam) for .+ from ([^ ]+) port [0-9]+`)

// Read a bounded rolling window. Overlap catches attempts across scan
// boundaries. The journal cursor of the final evidence prevents replays.
func (s *Scheduler) readJournal(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	since := now.Add(-max(2*s.cfg.ScanDuration, 30*time.Minute))
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE", "--lines=5000", "--since=@"+strconv.FormatInt(since.Unix(), 10), "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth")
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	alerts, err := journalAlerts(pipe)
	if err != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	if waitErr != nil {
		return waitErr
	}
	return s.storeJournal(alerts)
}

func journalAlerts(r io.Reader) ([]queue.Event, error) {
	type evidence struct {
		failures int
		cursor   string
		success  bool
	}
	byIP := map[string]evidence{}
	var alerts []queue.Event
	emit := func(ip string, g evidence) {
		e := queue.Event{Source: "journal", SrcIP: ip, Type: "ssh-failures", Severity: "medium", Level: 1, Status: "pending", JournalCursor: g.cursor, Payload: fmt.Sprintf("%d failed SSH authentications", g.failures)}
		if g.success {
			e.Type = "ssh-success-after-failures"
			e.Severity = "critical"
		}
		alerts = append(alerts, e)
	}
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 4096), 256<<10)
	for lines.Scan() {
		var row struct {
			Cursor  string `json:"__CURSOR"`
			Message string `json:"MESSAGE"`
		}
		if json.Unmarshal(lines.Bytes(), &row) != nil || row.Cursor == "" {
			continue
		}
		match := sshAuth.FindStringSubmatch(row.Message)
		if match == nil {
			continue
		}
		addr, err := netip.ParseAddr(match[3])
		if err != nil {
			continue
		}
		ip := addr.Unmap().String()
		g := byIP[ip]
		g.cursor = row.Cursor
		if match[1] == "Failed" {
			g.failures++
			byIP[ip] = g
			continue
		}
		if g.failures >= 5 {
			g.success = true
			emit(ip, g)
		}
		delete(byIP, ip)
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	for ip, g := range byIP {
		if g.failures >= 5 {
			emit(ip, g)
		}
	}
	return alerts, nil
}

func (s *Scheduler) storeJournal(events []queue.Event) error {
	pol := policy.New(s.cfg.Allowlist, s.cfg.MaxBanDuration)
	for _, e := range events {
		if !pol.ShouldEscalate(e.SrcIP, e.Severity) || s.q.HasCursor(e.JournalCursor) {
			continue
		}
		if _, err := s.Enqueue(e); err != nil {
			return err
		}
		metrics.Inc("aegis_journal_findings_total")
	}
	return nil
}
