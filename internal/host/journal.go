// Package host collects bounded, read-only signals on the local Linux host.
// Only a fixed vocabulary and counts cross the boundary into the event queue.
package host

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Finding struct {
	Kind, Cursor string
	Count        int
}
type Rule struct{ Severity, Summary string }

// Rule names and summaries are also used to constrain manual model context.
var rules = map[string]Rule{
	"tcp-pressure":      {"medium", "TCP listen drops or SYN cookies sent increased since the last sample. Check backlog saturation and traffic volume. This does not prove an attack."},
	"process-crash":     {"medium", "systemd recorded a process crash. Inspect the local crash report and recent deployments."},
	"connection-table":  {"high", "Kernel connection tracking table reported full. Check traffic load and resource limits."},
	"account-change":    {"medium", "Account or group change reported. Compare with approved administration."},
	"privilege-denied":  {"high", "Privilege or account switch denied. Review local authentication records."},
	"sudo-root":         {"medium", "Sudo recorded a command as root. Confirm the administrative session."},
	"access-denied":     {"medium", "AppArmor or SELinux denied access. Check the policy and affected workload."},
	"firewall-block":    {"medium", "Firewall blocks reached the reporting threshold. Check firewall logs for the sources."},
	"memory-pressure":   {"high", "Kernel reported an out-of-memory kill. Check resource limits and workload health."},
	"malware-detection": {"critical", "ClamAV reported a detection. Check the scanner report and incident response procedure."},
	"runtime-alert":     {"high", "Falco reported a runtime warning or higher. Check its rule, process and container evidence."},
	"network-alert":     {"high", "Suricata emitted an EVE alert. Check the original signature and traffic context."},
	"account-files":     {"high", "Local account or group configuration changed. Verify account and group membership."},
	"ssh-config":        {"high", "SSH server configuration changed. Verify the change against maintenance records."},
	"scheduled-tasks":   {"high", "System cron configuration changed. Check scheduled jobs and their owners."},
	"service-units":     {"high", "Local systemd configuration changed. Review units, timers and enabled services."},
	"loader-config":     {"critical", "System preload configuration changed. Verify it with a trusted administrator."},
	"name-resolution":   {"medium", "Local host mapping changed. Check the system hosts file."},
	"privilege-policy":  {"high", "Sudo policy changed. Check approved administrator permissions."},
}

func Lookup(name string) (Rule, bool) { r, ok := rules[name]; return r, ok }

type entry struct {
	Container string `json:"CONTAINER_NAME"`
	Cursor    string `json:"__CURSOR"`
	Message   string `json:"MESSAGE"`
	Comm      string `json:"_COMM"`
	Unit      string `json:"_SYSTEMD_UNIT"`
	Transport string `json:"_TRANSPORT"`
}

func classify(e entry) string {
	msg := strings.ToLower(e.Message)
	switch {
	case e.Unit != "" && strings.HasPrefix(e.Unit, "systemd-coredump@") && strings.Contains(msg, "dumped core"):
		return "process-crash"
	case e.Transport == "kernel":
		switch {
		case strings.Contains(msg, `apparmor="denied"`), strings.Contains(msg, "avc:  denied"), strings.Contains(msg, "avc: denied"):
			return "access-denied"
		case strings.Contains(msg, "nf_conntrack: table full"):
			return "connection-table"
		case strings.Contains(msg, "[ufw block]"):
			return "firewall-block"
		case strings.Contains(msg, "out of memory: killed process"), strings.Contains(msg, "oom-kill:"):
			return "memory-pressure"
		}
	case e.Unit == "clamav-daemon.service" || e.Unit == "clamav-clamonacc.service" || e.Comm == "clamscan" || e.Comm == "clamd" || e.Comm == "clamdscan":
		if strings.HasSuffix(strings.TrimSpace(msg), " found") {
			return "malware-detection"
		}
	case e.Container == "aegis-falco" || e.Unit == "falco.service" || e.Comm == "falco":
		var report struct {
			Priority string
			Rule     string
		}
		if json.Unmarshal([]byte(e.Message), &report) == nil && report.Rule != "" {
			switch strings.ToLower(report.Priority) {
			case "warning", "error", "critical", "alert", "emergency":
				return "runtime-alert"
			}
		}
	case e.Container == "aegis-suricata" || e.Unit == "suricata.service" || e.Comm == "suricata":
		var event struct {
			EventType string `json:"event_type"`
			Alert     *struct{ Signature string }
		}
		if json.Unmarshal([]byte(e.Message), &event) == nil && event.EventType == "alert" && event.Alert != nil && event.Alert.Signature != "" {
			return "network-alert"
		}
	case e.Comm == "sudo" || e.Comm == "su":
		if strings.Contains(msg, "authentication failure") || strings.Contains(msg, "not in sudoers") || strings.Contains(msg, "incorrect password") || strings.Contains(msg, "command not allowed") {
			return "privilege-denied"
		}
		if e.Comm == "sudo" && strings.Contains(msg, "user=root ; command=") {
			return "sudo-root"
		}
	case e.Comm == "useradd" || e.Comm == "usermod" || e.Comm == "userdel" || e.Comm == "groupadd" || e.Comm == "groupdel" || e.Comm == "groupmod" || e.Comm == "gpasswd":
		return "account-change"
	}
	return ""
}

const maxEntries = 5000

type Batch struct {
	Findings         []Finding
	Entries, Skipped int
}

func (b Batch) Status() string {
	switch {
	case b.Entries >= maxEntries:
		return "limit"
	case b.Skipped > 0:
		return "partial"
	case b.Entries == 0:
		return "empty"
	default:
		return "read"
	}
}

func parse(r io.Reader) (Batch, error) {
	var b Batch
	groups := map[string]Finding{}
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 4096), 256<<10)
	for lines.Scan() {
		b.Entries++
		var row entry
		if json.Unmarshal(lines.Bytes(), &row) != nil || row.Message == "" || row.Cursor == "" {
			b.Skipped++
			continue
		}
		kind := classify(row)
		if kind == "" {
			continue
		}
		f := groups[kind]
		f.Kind = kind
		f.Count++
		f.Cursor = fmt.Sprintf("host:%x", sha256.Sum256([]byte(kind+"\x00"+row.Cursor)))
		groups[kind] = f
	}
	if err := lines.Err(); err != nil {
		return Batch{}, err
	}
	for _, f := range groups {
		if f.Kind == "firewall-block" && f.Count < 20 {
			continue
		}
		b.Findings = append(b.Findings, f)
	}
	sort.Slice(b.Findings, func(i, j int) bool { return b.Findings[i].Kind < b.Findings[j].Kind })
	return b, nil
}

// Journal groups each class once per overlapping window. The final matching
// cursor identifies replays, even when earlier records leave the window.
func Journal(ctx context.Context, since time.Time) (Batch, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := []string{"--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE,_COMM,_SYSTEMD_UNIT,_TRANSPORT,CONTAINER_NAME", "--lines=" + strconv.Itoa(maxEntries), "--since=@" + strconv.FormatInt(since.Unix(), 10), "_TRANSPORT=kernel", "+"}
	for _, name := range strings.Fields("systemd-coredum sudo su useradd usermod userdel groupadd groupdel groupmod gpasswd clamscan clamd clamdscan falco suricata") {
		args = append(args, "_COMM="+name)
	}
	args = append(args, "+", "_SYSTEMD_UNIT=clamav-daemon.service", "_SYSTEMD_UNIT=clamav-clamonacc.service", "_SYSTEMD_UNIT=falco.service", "_SYSTEMD_UNIT=suricata.service", "+", "CONTAINER_NAME=aegis-falco", "CONTAINER_NAME=aegis-suricata")
	cmd := JournalCommand(ctx, args...)

	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return Batch{}, err
	}
	if err = cmd.Start(); err != nil {
		return Batch{}, err
	}
	b, err := parse(pipe)
	if err != nil {
		cancel()
	}
	wait := cmd.Wait()
	if err != nil {
		return Batch{}, err
	}
	return b, wait
}

// JournalCommand shares the same trusted search locations and minimal
// environment for SSH and host reports. Never use the caller's PATH.
func JournalCommand(ctx context.Context, args ...string) *exec.Cmd {
	path := "/usr/bin/journalctl"
	for _, candidate := range []string{path, "/bin/journalctl", "/usr/local/bin/journalctl"} {
		if _, err := exec.LookPath(candidate); err == nil {
			path = candidate
			break
		}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	return cmd
}
