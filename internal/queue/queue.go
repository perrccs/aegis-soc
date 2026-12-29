// Package queue provides a persistent JSON file-backed event queue.
package queue

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Event represents a normalized security event.
type Event struct {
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

// Queue is the persistent event store backed by a JSON file.
type Queue struct {
	path   string
	mu     sync.Mutex
	events []Event
	nextID uint
}

// NewJSON creates or opens a JSON-based queue.
func NewJSON(path string) *Queue {
	q := &Queue{path: path}
	if err := q.load(); err != nil && !os.IsNotExist(err) {
		log.Fatalf("failed to load queue: %v", err)
	}
	return q
}

func (q *Queue) load() error {
	data, err := os.ReadFile(q.path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &q.events); err != nil {
		return err
	}
	for _, e := range q.events {
		if e.ID >= q.nextID {
			q.nextID = e.ID + 1
		}
	}
	return nil
}

func (q *Queue) save() error {
	dir := filepath.Dir(q.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(q.events, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(q.path, data, 0644)
}

// Enqueue inserts a new event into the queue.
func (q *Queue) Enqueue(e Event) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	e.ID = q.nextID
	q.nextID++
	e.CreatedAt = time.Now()
	e.UpdatedAt = time.Now()
	q.events = append(q.events, e)
	return q.save()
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
			q.events[i].Status = status
			q.events[i].UpdatedAt = time.Now()
			return q.save()
		}
	}
	return nil
}

// Close is a no-op for the JSON queue.
func (q *Queue) Close() error {
	return nil
}
