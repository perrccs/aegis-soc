package host

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// Fixed locations only. Links are fingerprinted as links, never followed.
// Directories include their immediate children and one level of drop-ins.
var targets = []struct{ path, kind string }{
	{"passwd", "account-files"}, {"group", "account-files"},
	{"ssh/sshd_config", "ssh-config"}, {"ssh/sshd_config.d", "ssh-config"},
	{"crontab", "scheduled-tasks"}, {"cron.d", "scheduled-tasks"}, {"cron.daily", "scheduled-tasks"},
	{"systemd/system", "service-units"}, {"ld.so.preload", "loader-config"},
	{"hosts", "name-resolution"}, {"sudoers", "privilege-policy"}, {"sudoers.d", "privilege-policy"},
}

type budget struct {
	entries int
	bytes   int64
}

func fingerprint(root *os.Root, h hash.Hash, path string, depth int, b *budget) error {
	b.entries--
	if b.entries < 0 {
		return errors.New("entry limit")
	}
	info, err := root.Lstat(path)
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	fmt.Fprintf(h, "%q %d %d %d\n", path, info.Mode(), stat.Uid, stat.Gid)
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		link, err := root.Readlink(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "link %q\n", link)
	case info.IsDir() && depth < 2:
		dir, err := root.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(b.entries + 1)
		dir.Close()
		if err != nil && err != io.EOF {
			return err
		}
		sort.Strings(names)
		for _, name := range names {
			if err := fingerprint(root, h, filepath.Join(path, name), depth+1, b); err != nil {
				return err
			}
		}
	case info.Mode().IsRegular():
		if info.Size() > b.bytes {
			return errors.New("byte limit")
		}
		f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		current, err := f.Stat()
		if err != nil || !os.SameFile(info, current) || !current.Mode().IsRegular() {
			return errors.New("file changed")
		}
		fmt.Fprintf(h, "%d:", info.Size())
		n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
		if err != nil || n != info.Size() {
			return errors.New("incomplete file")
		}
		b.bytes -= n
	}
	return nil
}

func readState(path string) (map[string]string, error) {
	prev := map[string]string{}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return prev, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > 16384 {
		return nil, errors.New("unsafe state")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || json.Unmarshal(data, &prev) != nil || len(prev) == 0 {
		return nil, errors.New("invalid state")
	}
	for name, digest := range prev {
		known := false
		for _, t := range targets {
			if name == t.path {
				known = true
				break
			}
		}
		if !known {
			return nil, errors.New("unknown baseline target")
		}
		if digest != "absent" {
			bytes, err := hex.DecodeString(digest)
			if err != nil || len(bytes) != sha256.Size {
				return nil, errors.New("invalid baseline digest")
			}
		}
	}
	return prev, nil
}

func saveState(path string, state map[string]string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".host-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(state)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Baseline remembers that this worker has already established an initial
// snapshot. Do not silently recreate one that disappears while running.
type Baseline struct{ established bool }

func (b *Baseline) Integrity(queuePath string, save func(Finding) error) string {
	return b.compare("/etc", queuePath+".host-state", save)
}

// Advance a rolling baseline only after every corresponding finding was saved.
// Missing paths are distinguishable from paths we could not safely inspect.
func (b *Baseline) compare(dir, path string, save func(Finding) error) string {
	prev, err := readState(path)
	if err != nil {
		return "state error"
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "unavailable"
	}
	defer root.Close()
	initial := len(prev) == 0
	if initial && b.established {
		return "state error"
	}
	if !initial {
		b.established = true
	}
	changed := map[string]int{}
	var skipped []string
	dirty := false
	for _, t := range targets {
		h := sha256.New()
		err := fingerprint(root, h, t.path, 0, &budget{1024, 8 << 20})
		value := fmt.Sprintf("%x", h.Sum(nil))
		if err != nil {
			if _, lookup := root.Lstat(t.path); os.IsNotExist(lookup) {
				value = "absent"
			} else {
				skipped = append(skipped, t.kind)
				continue
			}
		}
		if old, ok := prev[t.path]; ok && old != value {
			changed[t.kind]++
		}
		if value != prev[t.path] {
			dirty = true
			prev[t.path] = value
		}
	}
	for kind, count := range changed {
		if save(Finding{Kind: kind, Count: count}) != nil {
			return "queue error"
		}
	}
	if dirty && saveState(path, prev) != nil {
		return "state error"
	}
	b.established = true
	status := "compared"
	if initial {
		status = "baseline created"
	}
	if len(skipped) == len(targets) {
		return "unavailable"
	}
	if len(skipped) > 0 {
		status += " · unreadable: " + strings.Join(skipped, ", ")
	}
	return status
}
