package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJournalSignals(t *testing.T) {
	cases := []struct {
		row  entry
		want string
	}{
		{entry{Comm: "sudo", Message: "authentication failure"}, "privilege-denied"},
		{entry{Comm: "sudo", Message: "test : TTY=pts ; USER=root ; COMMAND=/bin/test"}, "sudo-root"},
		{entry{Comm: "usermod", Message: "change group"}, "account-change"},
		{entry{Transport: "kernel", Message: `audit apparmor="DENIED"`}, "access-denied"},
		{entry{Transport: "kernel", Message: "avc:  denied"}, "access-denied"},
		{entry{Transport: "kernel", Message: "Memory cgroup out of memory: Killed process"}, "memory-pressure"},
		{entry{Transport: "kernel", Message: "nf_conntrack: table full, dropping packet"}, "connection-table"},
		{entry{Unit: "systemd-coredump@6.service", Message: "Process dumped core."}, "process-crash"},
		{entry{Unit: "clamav-daemon.service", Message: "PRIVATE: test FOUND"}, "malware-detection"},
		{entry{Comm: "falco", Message: `{"priority":"Warning","rule":"PRIVATE"}`}, "runtime-alert"},
		{entry{Comm: "suricata", Message: `{"event_type":"alert","alert":{"signature":"PRIVATE"}}`}, "network-alert"},
		{entry{Comm: "other", Message: "PRIVATE: test FOUND"}, ""},
		{entry{Comm: "other", Message: "[UFW BLOCK]"}, ""},
		{entry{Comm: "falco", Message: `{"priority":"Info","rule":"PRIVATE"}`}, ""},
		{entry{Comm: "suricata", Message: `{"event_type":"dns"}`}, ""},
	}
	for _, c := range cases {
		if got := classify(c.row); got != c.want {
			t.Fatalf("got %s want %s", got, c.want)
		}
		if c.want != "" {
			if _, ok := Lookup(c.want); !ok {
				t.Fatal(c.want)
			}
		}
	}
}

func TestJournalWindows(t *testing.T) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i := 1; i <= 20; i++ {
		enc.Encode(entry{Transport: "kernel", Cursor: fmt.Sprintf("PRIVATE%d", i), Message: "[UFW BLOCK] PRIVATE"})
		if i == 19 {
			batch, _ := parse(bytes.NewReader(b.Bytes()))
			if len(batch.Findings) != 0 {
				t.Fatal("early threshold")
			}
		}
	}
	first, err := parse(bytes.NewReader(b.Bytes()))
	if err != nil || len(first.Findings) != 1 || first.Findings[0].Count != 20 || first.Status() != "read" {
		t.Fatal(first, err)
	}
	b.WriteString("invalid\n")
	second, _ := parse(&b)
	if second.Status() != "partial" || first.Findings[0] != second.Findings[0] || strings.Contains(fmt.Sprint(second), "PRIVATE") {
		t.Fatal(second)
	}
	if (Batch{Entries: maxEntries}).Status() != "limit" || (Batch{}).Status() != "empty" {
		t.Fatal("lost coverage state")
	}
}

func TestIntegrityRollingBaseline(t *testing.T) {
	var baseline Baseline
	compare := baseline.compare
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "state")
	write := func(p, value string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	account := filepath.Join(root, "passwd")
	write(account, "PRIVATE")
	var got []Finding
	record := func(f Finding) error { got = append(got, f); return nil }
	if compare(root, path, record) != "baseline created" || len(got) != 0 {
		t.Fatal("initial alert")
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("unsafe state")
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte("PRIVATE")) {
		t.Fatal("raw data persisted")
	}
	write(account, "changed")
	if compare(root, path, func(Finding) error { return errors.New("failed") }) != "queue error" {
		t.Fatal("missed storage failure")
	}
	if compare(root, path, record) != "compared" || len(got) != 1 || got[0].Kind != "account-files" {
		t.Fatal(got)
	}
	compare(root, path, record)
	if len(got) != 1 {
		t.Fatal("repeat alert")
	}
	if err := os.Remove(account); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "cron.d"), 0700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(root, "cron.d", "job"), "private")
	compare(root, path, record)
	if len(got) != 3 {
		t.Fatal(got)
	}
	if err := os.Symlink(path, filepath.Join(root, "ld.so.preload")); err != nil {
		t.Fatal(err)
	}
	compare(root, path, record)
	compare(root, path, record)
	if len(got) != 4 || got[3].Kind != "loader-config" {
		t.Fatal("followed symlink or lost change")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if compare(root, path, record) != "state error" {
		t.Fatal("reinitialized missing state")
	}
	write(path, "corrupt")
	if compare(root, path, record) != "state error" {
		t.Fatal("ignored corrupt baseline")
	}
}

func TestTCPDeltas(t *testing.T) {
	var last TCP
	var count int
	store := func(f Finding) error {
		if f.Kind != "tcp-pressure" {
			t.Fatal(f)
		}
		count++
		return nil
	}
	for _, n := range []int{1, 1, 8, 8, 0, 1} {
		sample, err := parseTCP(fmt.Sprintf("TcpExt: ListenDrops Other SyncookiesSent\nTcpExt: %d 0 0\n", n))
		if err != nil {
			t.Fatal(err)
		}
		last.compare(sample, store)
	}
	if count != 2 {
		t.Fatal(count)
	}
	if _, err := parseTCP("TcpExt: ListenDrops\nTcpExt: 7"); err == nil {
		t.Fatal("missing fields accepted")
	}
}

func TestContainerReports(t *testing.T) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for name, msg := range map[string]string{
		"aegis-falco":    `{"priority":"Warning","rule":"PRIVATE"}`,
		"aegis-suricata": `{"event_type":"alert","alert":{"signature":"PRIVATE"}}`,
		"unrelated":      `{"priority":"Warning","rule":"PRIVATE"}`,
	} {
		if err := enc.Encode(map[string]string{"__CURSOR": name, "_COMM": "dockerd", "CONTAINER_NAME": name, "MESSAGE": msg}); err != nil {
			t.Fatal(err)
		}
	}
	batch, err := parse(&buf)
	if err != nil || len(batch.Findings) != 2 || batch.Findings[0].Kind != "network-alert" || batch.Findings[1].Kind != "runtime-alert" || batch.Findings[1].Count != 1 || strings.Contains(fmt.Sprint(batch), "PRIVATE") {
		t.Fatal(batch, err)
	}
}

func TestJournalIgnoresCallerPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	cmd := JournalCommand(t.Context(), "--version")
	switch cmd.Path {
	case "/usr/bin/journalctl", "/bin/journalctl", "/usr/local/bin/journalctl":
	default:
		t.Fatal("unexpected journal path", cmd.Path)
	}
}
