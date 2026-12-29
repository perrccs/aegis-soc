package queue

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// LockWriter reserves the queue for one process. The lock must outlive
// every write. Lock a stable sibling because save replaces the snapshot.
func LockWriter(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, fmt.Errorf("queue in use by another writer, stop AEGIS before marking events reviewed")
		}
		return nil, err
	}
	return f, nil
}

// Lookup returns a copy for inspection without exposing the queue slice.
func (q *Queue) Lookup(id uint) (Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, e := range q.events {
		if e.ID == id {
			return e, nil
		}
	}
	return Event{}, fmt.Errorf("event %d not found", id)
}
