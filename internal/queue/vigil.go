package queue

import (
	"errors"
	"time"
)

// ChangeVigil reserves before sending. A crash leaves the event locked against
// duplicate creation until an operator checks the remote case list.
func (q *Queue) ChangeVigil(id uint, created time.Time, state, caseID string) (Event, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.events {
		e := &q.events[i]
		if e.ID != id || !e.CreatedAt.Equal(created) || e.Status != "pending" {
			continue
		}
		if state == "reserved" {
			if e.VigilState != "" || caseID != "" {
				break
			}
		} else if e.VigilState != "reserved" || !((state == "linked" && caseID != "") || (state == "" && caseID == "")) {
			break
		}
		old := *e
		e.VigilState, e.VigilCase = state, caseID
		if err := q.save(func() { *e = old }); err != nil {
			return Event{}, err
		}
		return *e, nil
	}
	return Event{}, errors.New("event unavailable or already submitted")
}
