package queue

import (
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

// Reserve persists the attempt before network I/O. An interrupted request
// still counts because the provider may have received it.
func (q *Queue) Reserve(id uint, now time.Time, cost, daily int, cooldown time.Duration) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	index := -1
	daily = q.remaining(now, daily)
	for i := range q.events {
		e := &q.events[i]
		if e.ID == id {
			index = i
		}
	}
	if index < 0 || cost <= 0 || daily < cost {
		return false, nil
	}
	e := &q.events[index]
	if e.Investigation != nil || e.Status != "pending" || e.Decision != "flagged" {
		return false, nil
	}
	for i := range q.events {
		prev := &q.events[i]
		if prev.SrcIP == e.SrcIP && prev.Investigation != nil && now.Sub(prev.Investigation.Started) < cooldown {
			return false, nil
		}
	}
	e.Investigation = &Investigation{Started: now, Tokens: cost, State: "reserved"}
	if err := q.save(); err != nil {
		e.Investigation = nil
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
		if err := q.save(); err != nil {
			e.Investigation = old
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

// remaining runs under q.mu. Chat and automated attempts share a UTC budget.
func (q *Queue) remaining(now time.Time, daily int) int {
	today := now.UTC().Truncate(24 * time.Hour)
	day := today.Format(time.DateOnly)
	for i := range q.events {
		e := &q.events[i]
		if a := e.Investigation; a != nil && !a.Started.Before(today) {
			daily -= min(daily, a.Tokens)
		}
		if e.ChatDay == day {
			daily -= min(daily, e.ChatTokens)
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
func (q *Queue) ReserveChat(id uint, now time.Time, cost, daily int) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if cost <= 0 || q.remaining(now, daily) < cost {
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
			e.ChatTokens = 0
		}
		e.ChatTokens += cost
		if err := q.save(); err != nil {
			*e = old
			return false, err
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown event")
}
