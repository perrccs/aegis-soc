package guard

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Only internal action names and numeric IDs belong in this file.
// Verification detects edits and interior deletions, not tail truncation.
type auditLog struct {
	mu        sync.Mutex
	key, last string
	file      *os.File
}

func (a *auditLog) tag(line string) string {
	m := hmac.New(sha256.New, []byte(a.key))
	io.WriteString(m, a.last+" "+line)
	return hex.EncodeToString(m.Sum(nil))
}

func openAudit(path, key string) (*auditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("audit file must be owner-only")
	}
	if info.Size() > 0 {
		var end [1]byte
		if _, err := f.ReadAt(end[:], info.Size()-1); err != nil || end[0] != '\n' {
			f.Close()
			return nil, errors.New("incomplete audit entry")
		}
	}
	a := &auditLog{file: f, key: key}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		tag, line, ok := strings.Cut(scanner.Text(), " ")
		if !ok || !hmac.Equal([]byte(tag), []byte(a.tag(line))) {
			f.Close()
			return nil, errors.New("audit chain verification failed")
		}
		a.last = tag
	}
	if err := scanner.Err(); err != nil {
		f.Close()
		return nil, err
	}
	return a, nil
}

func (a *auditLog) append(action string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	line := time.Now().UTC().Format(time.RFC3339Nano) + " " + action
	tag := a.tag(line)
	if _, err := io.WriteString(a.file, tag+" "+line+"\n"); err != nil {
		return err
	}
	a.last = tag
	return a.file.Sync()
}
