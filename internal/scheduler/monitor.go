package scheduler

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

type hostMonitor struct {
	mu            sync.RWMutex
	updates, news string
	check         sync.Mutex
	services      string
	checked       time.Time
}

const threatURL = "https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/"

func (m *hostMonitor) run(ctx context.Context, feed bool) {
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for ctx.Err() == nil {
		m.mu.Lock()
		m.updates = maintenance()
		m.news = "Threat news is off. Enable threat_feed in normal or economy mode and restart."
		if feed {
			m.news = "Fetching public threat headlines…"
		}
		m.mu.Unlock()
		if feed {
			result, err := headlines(ctx)
			if err != nil {
				result = "Threat feed unavailable. Retrying in six hours."
			}
			m.mu.Lock()
			m.news = "Feed check " + stamp(time.Now()) + "\n" + result
			m.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

var securityCount = regexp.MustCompile(`(?mi)^([0-9]{1,7}) (?:of these updates? (?:is|are) (?:an? )?(?:standard )?security updates?|security updates? (?:can be applied|available))\b`)

func maintenance() string {
	out := "Maintenance snapshot " + stamp(time.Now())
	count := "unknown (no readable Ubuntu update summary)"
	if f, err := os.Open("/var/lib/update-notifier/updates-available"); err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err == nil && info.Mode().IsRegular() {
			b, err := io.ReadAll(io.LimitReader(f, 16384))
			if match := securityCount.FindSubmatch(b); err == nil && match != nil {
				count = string(match[1]) + " per local summary dated " + stamp(info.ModTime())
			}
		}
	}
	out += "\nPending security updates: " + count
	if _, err := os.Stat("/run/reboot-required"); err == nil {
		out += "\nOS requested a reboot."
	}
	signatures := "unknown"
	for _, path := range []string{"/var/lib/clamav/daily.cld", "/var/lib/clamav/daily.cvd"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			signatures = stamp(info.ModTime())
			break
		}
	}
	return out + "\nClamAV daily file modified: " + signatures + "\nCached notices only. No package refresh or malware scan performed."
}

// No shell, inherited credentials, command output or operator-controlled arguments.
func unitStatus(ctx context.Context, unit string) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "is-active", "--quiet", unit)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.WaitDelay = 200 * time.Millisecond
	err := cmd.Run()
	if err == nil {
		return "active"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 3 {
		return "inactive or missing"
	}
	return "unknown"
}

func (m *hostMonitor) serviceStatus(ctx context.Context) string {
	if !m.check.TryLock() {
		return "Service check already running. Retry shortly."
	}
	defer m.check.Unlock()
	if time.Since(m.checked) > 15*time.Second {
		cs := unitStatus(ctx, "crowdsec.service")
		fw := unitStatus(ctx, "crowdsec-firewall-bouncer.service")
		av := unitStatus(ctx, "clamav-daemon.service")
		if ctx.Err() != nil {
			return "Service check interrupted."
		}
		m.checked = time.Now()
		m.services = fmt.Sprintf("systemd at %s · CrowdSec %s · firewall bouncer %s · ClamAV %s\nVerify blocking separately in your bouncer.", stamp(m.checked), cs, fw, av)
	}
	return m.services
}

func headlines(ctx context.Context) (string, error) {
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	client := http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, threatURL, nil)
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", errors.New("feed unavailable")
	}
	return parseFeed(res.Body)
}

func parseFeed(r io.Reader) (string, error) {
	const limit = 2 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	var rss struct {
		Items []struct {
			Title string `xml:"title"`
			Date  string `xml:"pubDate"`
		} `xml:"channel>item"`
	}
	if err != nil || len(data) > limit || xml.Unmarshal(data, &rss) != nil {
		return "", errors.New("invalid feed")
	}
	lines := []string{"Microsoft Threat Intelligence · public headlines, no local detection implied"}
	for _, item := range rss.Items {
		date, err := time.Parse(time.RFC1123Z, item.Date)
		title := strings.Join(strings.Fields(item.Title), " ")
		if err != nil || title == "" || len(title) > 300 {
			continue
		}
		lines = append(lines, date.UTC().Format("2006-01-02")+" · "+title)
		if len(lines) == 4 {
			break
		}
	}
	if len(lines) == 1 {
		return "", errors.New("no dated headlines")
	}
	return strings.Join(lines, "\n"), nil
}
