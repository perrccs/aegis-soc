// Package queue provides a persistent JSON file-backed event queue.
package queue

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Event represents a normalized security event.
type Event struct {
	VigilState      string         `json:"vigil_state,omitempty"`
	VigilCase       string         `json:"vigil_case,omitempty"`
	ChatDay         string         `json:"chat_day,omitempty"`
	RoutineRequests int            `json:"routine_requests,omitempty"`
	JournalCursor   string         `json:"journal_cursor,omitempty"`
	Investigation   *Investigation `json:"investigation,omitempty"`
	Risk            int            `json:"risk_score,omitempty"`
	Decision        string         `json:"ai_decision,omitempty"`
	Reserved        int            `json:"shadow_tokens,omitempty"`

	ID        uint      `json:"id"`
	Source    string    `json:"source"`
	Type      string    `json:"type"`
	Severity  string    `json:"severity"`
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	Payload   string    `json:"payload"`
	Status    string    `json:"status"`
	Level     int       `json:"level"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BreaksCooldown allows a severity upgrade through both flagging and
// reservation. It never waives the global request interval.
func (e Event) BreaksCooldown(previous Event) bool {
	return e.Severity == "critical" && previous.Severity != "critical"
}

// Queue is the persistent event store backed by a JSON file.
type Queue struct {
	path          string
	mu            sync.Mutex
	events        []Event
	nextID        uint
	snapshot      os.FileInfo
	writeFailed   bool
	syncDir       func(*os.File) error
	durabilityErr error
}

// Open loads an existing snapshot or initializes an empty queue for a new path.
// Never follow an indirect path to another file or block on a named pipe.
func Open(path string) (*Queue, error) {
	q := &Queue{path: path, syncDir: (*os.File).Sync}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return q, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open queue: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("queue must be an owner-only regular file")
	}
	q.snapshot = info
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &q.events); err != nil {
		return nil, fmt.Errorf("decode queue: %w", err)
	}
	if q.events == nil {
		return nil, fmt.Errorf("queue must contain a JSON array")
	}
	seen := make(map[uint]bool, len(q.events))
	for _, e := range q.events {
		if seen[e.ID] || e.ID == ^uint(0) {
			return nil, fmt.Errorf("invalid or duplicate event ID %d", e.ID)
		}
		seen[e.ID] = true
		q.nextID = max(q.nextID, e.ID+1)
	}
	return q, nil
}

// unchanged checks the last snapshot before replacement. The writer lock
// coordinates ALYA processes, but external restores do not take that lock.
func (q *Queue) unchanged() bool {
	current, err := os.Lstat(q.path)
	if q.snapshot == nil {
		return os.IsNotExist(err)
	}
	return err == nil && os.SameFile(current, q.snapshot) &&
		current.Size() == q.snapshot.Size() && current.ModTime().Equal(q.snapshot.ModTime()) &&
		current.Mode().Perm()&0077 == 0 && current.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// Healthy reports snapshot drift or an unresolved write failure without writing a test event.
func (q *Queue) Healthy() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return !q.writeFailed && q.unchanged()
}

// Before rename we can undo the change. After rename a failed directory
// sync leaves durability uncertain. Keep the visible state and stop writes
// until an operator checks the filesystem and reopens the queue.
func (q *Queue) save(undo func()) (err error) {
	installed := false
	defer func() {
		q.writeFailed = err != nil
		if err != nil && !installed && undo != nil {
			undo()
		}
	}()
	if q.durabilityErr != nil {
		return q.durabilityErr
	}
	if !q.unchanged() {
		return fmt.Errorf("queue snapshot changed externally, stop and inspect the queue")
	}

	dir := filepath.Dir(q.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	// Replace the previous snapshot only after the new one is complete.
	f, err := os.CreateTemp(dir, ".events-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(q.events)
	if err == nil {
		err = f.Sync()
	}
	info, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil {
		return statErr
	}
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if !q.unchanged() {
		return fmt.Errorf("queue changed during save")
	}
	if err := os.Rename(f.Name(), q.path); err != nil {
		return err
	}
	installed = true
	q.snapshot = info
	if err := q.syncDir(parent); err != nil {
		q.durabilityErr = fmt.Errorf("queue replaced but directory sync failed, inspect storage before restarting: %w", err)
		return q.durabilityErr
	}
	return nil
}

// Initialize persists an empty array before the first service start. This
// makes an idle installation distinguishable from a deleted snapshot.
func (q *Queue) Initialize() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.snapshot != nil {
		return q.durabilityErr
	}
	q.events = []Event{}
	return q.save(nil)
}

// Enqueue returns the persisted event including its assigned ID.
func (q *Queue) Enqueue(e Event) (Event, error) {
	return q.EnqueueWith(e, nil)
}

// EnqueueWith evaluates and persists under one lock. The callback must
// treat history as read-only and must not retain it or call queue methods.
func (q *Queue) EnqueueWith(e Event, evaluate func(*Event, []Event)) (Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.nextID == ^uint(0) {
		return Event{}, fmt.Errorf("event IDs exhausted")
	}
	e.ID = q.nextID
	e.CreatedAt = time.Now()
	e.UpdatedAt = e.CreatedAt
	if evaluate != nil {
		evaluate(&e, q.events)
	}
	q.events = append(q.events, e)
	q.nextID++
	if err := q.save(func() {
		q.nextID--
		i := len(q.events) - 1
		q.events[i] = Event{}
		q.events = q.events[:i]
	}); err != nil {
		return Event{}, err
	}
	return e, nil
}

// Pending returns events awaiting investigation.
func (q *Queue) Pending(limit int) ([]Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	var pending []Event
	for _, e := range q.events {
		if e.Status == "pending" {
			pending = append(pending, e)
		}
	}

	sort.Slice(pending, func(i, j int) bool {
		return pending[i].CreatedAt.Before(pending[j].CreatedAt)
	})

	if limit > 0 && len(pending) > limit {
		pending = pending[:limit]
	}
	return pending, nil
}

// UpdateStatus changes an event's status.
func (q *Queue) UpdateStatus(id uint, status string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.events {
		if q.events[i].ID == id {
			if status == "reviewed" && q.events[i].Status != "pending" {
				return fmt.Errorf("event %d is %s, only pending events can be reviewed", id, q.events[i].Status)
			}
			old := q.events[i]
			q.events[i].Status = status
			q.events[i].UpdatedAt = time.Now()
			if err := q.save(func() { q.events[i] = old }); err != nil {
				return err
			}
			return nil
		}
	}
	return fmt.Errorf("event %d not found", id)
}

// RecentPending avoids copying the entire queue for each periodic scan.
func (q *Queue) RecentPending(since time.Time) []Event {
	q.mu.Lock()
	defer q.mu.Unlock()
	var result []Event
	for i := range q.events {
		e := &q.events[i]
		if e.Status == "pending" && e.Level == 1 && !e.CreatedAt.Before(since) {
			result = append(result, *e)
		}
	}
	return result
}

// Latest returns a bounded snapshot in reverse insertion order and the
// total queue size. Investigation records are immutable once published.
func (q *Queue) Latest(limit int) ([]Event, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := len(q.events)
	result := make([]Event, min(n, limit))
	for i := range result {
		result[i] = q.events[n-1-i]
	}
	return result, n
}
