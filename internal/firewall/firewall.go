// Package firewall provides restricted CrowdSec bouncer / nftables enforcement.
package firewall

import (
	"fmt"
	"log"
	"net"
	"time"
)

// Controller manages temporary IP blocks via CrowdSec bouncer or nftables.
type Controller struct {
	allowlist map[string]bool
	maxBan    time.Duration
}

// New creates a firewall controller.
func New(allowlist []string, maxBan string) (*Controller, error) {
	al := make(map[string]bool)
	for _, ip := range allowlist {
		al[ip] = true
	}
	dur, _ := time.ParseDuration(maxBan)
	return &Controller{allowlist: al, maxBan: dur}, nil
}

// Block temporarily blocks an IP. Returns error if IP is allowlisted.
func (c *Controller) Block(ip string, duration time.Duration) error {
	if c.allowlist[ip] {
		return fmt.Errorf("refusing to block allowlisted IP: %s", ip)
	}
	if duration > c.maxBan {
		duration = c.maxBan
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid IP: %s", ip)
	}
	log.Printf("blocking %s for %s", ip, duration)
	// In production: call CrowdSec local API /decisions or nftables
	return nil
}

// Unblock removes a block.
func (c *Controller) Unblock(ip string) error {
	log.Printf("unblocking %s", ip)
	return nil
}

// List returns currently blocked IPs (stub).
func (c *Controller) List() []string {
	return nil
}
