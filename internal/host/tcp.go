package host

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// Aggregate kernel counters in this network namespace only. No sockets,
// peers, packet payloads or destination addresses are collected.
type TCP struct {
	drops, cookies uint64
	valid          bool
}

func parseTCP(data string) (TCP, error) {
	lines := strings.Split(data, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "TcpExt: ") || i+1 >= len(lines) {
			continue
		}
		keys, values := strings.Fields(line), strings.Fields(lines[i+1])
		if len(keys) != len(values) || values[0] != "TcpExt:" {
			break
		}
		counters := map[string]uint64{}
		for j, key := range keys {
			if key == "ListenDrops" || key == "SyncookiesSent" {
				n, err := strconv.ParseUint(values[j], 10, 64)
				if err != nil {
					return TCP{}, err
				}
				counters[key] = n
			}
		}
		if len(counters) == 2 {
			return TCP{counters["ListenDrops"], counters["SyncookiesSent"], true}, nil
		}
		break
	}
	return TCP{}, errors.New("missing TCP counters")
}

func (t *TCP) Sample(save func(Finding) error) string {
	data, err := os.ReadFile("/proc/net/netstat")
	if err != nil {
		return "unavailable"
	}
	next, err := parseTCP(string(data))
	if err != nil {
		return "unavailable"
	}
	return t.compare(next, save)
}

func (t *TCP) compare(next TCP, save func(Finding) error) string {
	if !t.valid || next.drops < t.drops || next.cookies < t.cookies {
		*t = next
		return "baseline"
	}
	// One observation per scan even if both counters increment.
	if next.drops > t.drops || next.cookies > t.cookies {
		if err := save(Finding{Kind: "tcp-pressure", Count: 1}); err != nil {
			return "queue error"
		}
	}
	*t = next
	return "compared"
}
