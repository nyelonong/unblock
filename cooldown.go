package unblock

import (
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultCooldownWindow is used when NewCooldown receives a zero duration.
const DefaultCooldownWindow = 6 * time.Hour

const maxCooldownEntries = 4096

// Cooldown records hosts that just blocked us.
//
// Cloudflare blocks are sticky: repeating a request to the same host within a
// short window tends to escalate the block (challenge becomes block). A
// cooldown buys distance before that host is attempted again.
type Cooldown struct {
	window time.Duration
	now    func() time.Time

	mu    sync.Mutex
	until map[string]time.Time
}

// NewCooldown creates a Cooldown with the given window. Zero means
// DefaultCooldownWindow.
func NewCooldown(window time.Duration) *Cooldown {
	if window <= 0 {
		window = DefaultCooldownWindow
	}
	return &Cooldown{window: window, until: make(map[string]time.Time)}
}

func (c *Cooldown) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Allow reports whether the host may be attempted now.
func (c *Cooldown) Allow(host string) bool {
	now := c.clock()
	key := hostKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	u, ok := c.until[key]
	if !ok {
		return true
	}
	if now.After(u) {
		delete(c.until, key)
		return true
	}
	return false
}

// Remaining returns how long the host stays parked (0 when it is allowed).
func (c *Cooldown) Remaining(host string) time.Duration {
	now := c.clock()
	key := hostKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	u, ok := c.until[key]
	if !ok {
		return 0
	}
	if d := u.Sub(now); d > 0 {
		return d
	}
	delete(c.until, key)
	return 0
}

// Mark parks the host for the default cooldown window.
func (c *Cooldown) Mark(host string) {
	c.MarkFor(host, c.window)
}

// MarkFor parks the host for d, or for the default window when d <= 0.
func (c *Cooldown) MarkFor(host string, d time.Duration) {
	if d <= 0 {
		d = c.window
	}
	now := c.clock()
	key := hostKey(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.until[key]; !exists && len(c.until) >= maxCooldownEntries {
		c.evictLocked(now)
	}
	c.until[key] = now.Add(d)
}

func (c *Cooldown) evictLocked(now time.Time) {
	var oldestKey string
	var oldestUntil time.Time
	for k, u := range c.until {
		if !u.After(now) {
			delete(c.until, k)
			continue
		}
		if oldestKey == "" || u.Before(oldestUntil) {
			oldestKey = k
			oldestUntil = u
		}
	}
	if len(c.until) >= maxCooldownEntries && oldestKey != "" {
		delete(c.until, oldestKey)
	}
}

// Reset clears the cooldown marker for a host.
func (c *Cooldown) Reset(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.until, hostKey(host))
}

func hostKey(host string) string { return strings.ToLower(host) }

// HostOf returns the host (without port) of a URL, or the input unchanged when
// it cannot be parsed.
func HostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	return u.Hostname()
}
