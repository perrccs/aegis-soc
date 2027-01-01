package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"alya-soc/internal/guard"
	"alya-soc/internal/queue"
)

const usage = "usage: alya [--config PATH] [pending [LIMIT] | show ID | review ID]"

// review opens an independent snapshot for reads. Take the writer lock
// before loading for mutations so we never save a stale snapshot.
func review(path string, args []string, out io.Writer) error {
	if len(args) == 0 || len(args) > 2 {
		return fmt.Errorf("%s", usage)
	}
	if err := checkState(path, true); err != nil {
		return err
	}
	switch args[0] {
	case "pending":
		limit := 20
		if len(args) == 2 {
			n, err := strconv.Atoi(args[1])
			if err != nil || n < 1 || n > 1000 {
				return fmt.Errorf("pick a limit from 1 to 1000")
			}
			limit = n
		}
		q, err := queue.Open(path)
		if err != nil {
			return err
		}
		events, err := q.Pending(0)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			_, err := fmt.Fprintln(out, "nothing pending right now")
			return err
		}
		rows := events[:min(limit, len(events))]
		fmt.Fprintf(out, "%d of %d pending alerts, oldest first\n", len(rows), len(events))
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tRECEIVED (UTC)\tSEVERITY\tRISK\tAI DECISION\tORIGIN\tSCENARIO")
		for _, e := range rows {
			origin := e.SrcIP
			if e.Source == "host" {
				origin = "Local host"
			}
			fmt.Fprintf(w, "%d\t%s\t%q\t%d\t%q\t%q\t%.100q\n", e.ID, e.CreatedAt.UTC().Format(time.DateTime), e.Severity, e.Risk, e.Decision, origin, e.Type)
		}
		return w.Flush()
	case "show", "review":
		if len(args) != 2 {
			return fmt.Errorf("%s", usage)
		}
		n, err := strconv.ParseUint(args[1], 10, strconv.IntSize)
		if err != nil {
			return fmt.Errorf("use the alert number without the #, like 251")
		}
		id := uint(n)
		if args[0] == "show" {
			q, err := queue.Open(path)
			if err != nil {
				return err
			}
			e, err := q.Lookup(id)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(e)
		}
		lock, err := queue.LockWriter(path)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err := checkState(path, true); err != nil {
			return err
		}
		access, err := guard.Open(path, false)
		if err != nil {
			return err
		}
		defer access.Close()
		if err := access.Record(fmt.Sprintf("cli.review.requested %d", id)); err != nil {
			return err
		}
		q, err := queue.Open(path)
		if err != nil {
			return err
		}
		if err := q.UpdateStatus(id, "reviewed"); err != nil {
			return err
		}
		if err := access.Record(fmt.Sprintf("cli.review.complete %d", id)); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "marked alert #%d as reviewed\n", id)
		return err
	default:
		return fmt.Errorf("%s", usage)
	}
}
