package queue

import (
	"errors"
	"fmt"
	"time"
)

// Investigation is replaced as a whole so readers of an earlier snapshot
// never observe a partial result.
type Investigation struct {
	Started time.Time `json:"started"`
	Tokens  int       `json:"reserved_tokens"`
	State   string    `json:"state"`
	Report  string    `json:"report,omitempty"`
}

// ErrPaced means the event remains unsent. The worker should refresh its
// candidates after the minimum interval, including after a process restart.
var ErrPaced = errors.New("automatic assessment interval active")

// Reserve persists the attempt before network I/O. An interrupted request
// still counts because the provider may have received it.
func (q *Queue) Reserve(id uint, now time.Time, cost int, cooldown, interval time.Duration) (bool, error) {
	return q.ReserveWithAudit(id, now, cost, cooldown, interval, nil)
}

// ReserveWithAudit records intent after eligibility checks but before consuming
// an attempt. The callback runs under the queue lock and must not reenter it.
func (q *Queue) ReserveWithAudit(id uint, now time.Time, cost int, cooldown, interval time.Duration, audit func() error) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	index := -1

	for i := range q.events {
		e := &q.events[i]
		if e.ID == id {
			index = i
		}
	}
	if index < 0 || cost <= 0 {
		return false, nil
	}
	e := &q.events[index]
	if e.Investigation != nil || e.Status != "pending" || e.Decision != "flagged" {
		return false, nil
	}
	paced := false
	for i := range q.events {
		prev := &q.events[i]
		if prev.Investigation == nil {
			continue
		}
		elapsed := now.Sub(prev.Investigation.Started)
		if elapsed < interval {
			paced = true
		}
		if prev.SrcIP == e.SrcIP && elapsed < cooldown && !e.BreaksCooldown(*prev) {
			return false, nil
		}
	}
	if paced {
		return false, ErrPaced
	}
	if audit != nil {
		if err := audit(); err != nil {
			return false, fmt.Errorf("audit unavailable: %w", err)
		}
	}
	e.Investigation = &Investigation{Started: now, Tokens: cost, State: "reserved"}
	if err := q.save(func() { e.Investigation = nil }); err != nil {
		return false, err
	}
	return true, nil
}

func (q *Queue) Finish(id uint, report string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.events {
		e := &q.events[i]
		if e.ID != id || e.Investigation == nil {
			continue
		}
		old := e.Investigation
		result := *old
		result.State = "failed"
		if report != "" {
			result.State = "complete"
			result.Report = report
		}
		e.Investigation = &result
		if err := q.save(func() { e.Investigation = old }); err != nil {
			return err
		}
		return nil
	}
	return fmt.Errorf("missing investigation for event %d", id)
}

func (q *Queue) HasCursor(cursor string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := len(q.events) - 1; i >= 0; i-- {
		if q.events[i].JournalCursor == cursor {
			return true
		}
	}
	return false
}

// remaining counts routine chat attempts across this queue under q.mu.
func (q *Queue) remaining(now time.Time, daily int) int {
	day := now.UTC().Format(time.DateOnly)
	for i := range q.events {
		e := &q.events[i]
		if e.ChatDay == day {
			daily -= min(daily, e.RoutineRequests)
		}
	}
	return daily
}

func (q *Queue) Remaining(now time.Time, daily int) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.remaining(now, daily)
}

// ReserveChat counts explicit operator requests without saving the conversation.
func (q *Queue) ReserveChat(id uint, now time.Time, daily int) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.remaining(now, daily) <= 0 {
		return false, nil
	}
	day := now.UTC().Format(time.DateOnly)
	for i := range q.events {
		e := &q.events[i]
		if e.ID != id {
			continue
		}
		old := *e
		if e.ChatDay != day {
			e.ChatDay = day
			e.RoutineRequests = 0
		}
		e.RoutineRequests++
		if err := q.save(func() { *e = old }); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown event")
}
