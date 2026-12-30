package scheduler

import (
	"strings"
	"testing"
)

func TestFeedLimitsAndSelection(t *testing.T) {
	item := `<item><title>Security &amp; news</title><pubDate>Wed, 11 Mar 2026 09:00:00 +0000</pubDate><description>untrusted</description><link>https://example.org</link></item>`
	feed := "<rss><channel>" + strings.Repeat(item, 4) + "</channel></rss>"
	result, err := parseFeed(strings.NewReader(feed))
	if err != nil || strings.Count(result, "2026-03-11 · Security & news") != 3 || strings.Contains(result, "untrusted") || strings.Contains(result, "example.org") {
		t.Fatalf("unexpected headlines %q %v", result, err)
	}
	for _, bad := range []string{"invalid", "<rss/>", strings.ReplaceAll(feed, "2026", "bad"), feed + strings.Repeat(" ", 2<<20)} {
		if _, err := parseFeed(strings.NewReader(bad)); err == nil {
			t.Error("accepted invalid feed")
		}
	}
}

func TestUpdateSummary(t *testing.T) {
	for _, line := range []string{"3 of these updates are standard security updates.", "3 security updates can be applied immediately."} {
		if match := securityCount.FindStringSubmatch(line); match == nil || match[1] != "3" {
			t.Fatal(line)
		}
	}
	if securityCount.MatchString("4 updates can be applied immediately.") {
		t.Fatal("general count treated as security updates")
	}
}
