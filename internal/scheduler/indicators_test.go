package scheduler

import (
	"os"
	"testing"

	"alya-soc/internal/queue"
	"alya-soc/internal/testutil"
	"alya-soc/pkg/config"
)

func TestRetrospective(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/list"
	q := testutil.Queue(t, dir+"/queue")
	s := New(q, &config.Config{IndicatorFile: path})
	e, err := q.Enqueue(queue.Event{Status: "reviewed", SrcIP: "192.0.2.7", Source: "journal"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = q.Enqueue(queue.Event{Source: "host", SrcIP: e.SrcIP}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data, state string
		hit         bool
	}{
		{"# new\n::ffff:192.0.2.7\n", "checked", true}, {"192.0.2.7\nbad", "unavailable", false}, {"2001:db8::7", "checked", false}, {"", "unavailable", false},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		s.scanIndicators()
		events, _ := q.Latest(ReviewLimit)
		got := s.Indicators(events)
		if got.State != tc.state || got.Matches[e.ID] != tc.hit || len(got.Matches) > 1 || got.Count > 1 {
			t.Fatal(got)
		}
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if checkIndicators(path+".link", nil).State != "unavailable" {
		t.Fatal("followed symlink")
	}
	if got, _ := q.Lookup(e.ID); got.Status != "reviewed" || got.Decision != e.Decision {
		t.Fatal(got)
	}
}

func TestMatchWindowMovesBeforeNextScan(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/list"
	if err := os.WriteFile(path, []byte("192.0.2.7"), 0600); err != nil {
		t.Fatal(err)
	}
	old := []queue.Event{{ID: 1, SrcIP: "192.0.2.7"}, {ID: 2, SrcIP: "192.0.2.8"}}
	s := New(nil, &config.Config{IndicatorFile: path})
	s.sweep = checkIndicators(path, old)
	current := []queue.Event{old[1], {ID: 3, SrcIP: "192.0.2.7"}}
	got := s.Indicators(current)
	if got.Count != 1 || len(got.Matches) != 0 {
		t.Fatalf("expired hit or unscanned event counted: %+v", got)
	}
	if !s.sweep.Matches[1] {
		t.Fatal("mutated the shared scan")
	}

}
