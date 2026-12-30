package protocol

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/relay"
)

// authBanList implements invalid_access_*: a client IP that fails authentication `count` times
// within `window` is refused for `ban`. Banned connections are drained silently like any other
// failed probe, so the ban itself is not a fingerprint. Loopback/private peers (local relays,
// health checks) are never banned.
type authBanList struct {
	mu      sync.Mutex
	entries map[netip.Addr]*authBanEntry
	sweepAt int64
}

type authBanEntry struct {
	windowStart int64
	failures    int
	bannedUntil int64
}

const authBanMaxEntries = 200000

func (s *Server) validBanIP(ip netip.Addr) (netip.Addr, bool) {
	if !s.cfg.InvalidAccessEnable || !ip.IsValid() {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() {
		return ip, false
	}
	return ip, true
}

func (s *Server) clientIPForBan(conn net.Conn) (netip.Addr, bool) {
	if !s.cfg.InvalidAccessEnable || conn == nil {
		return netip.Addr{}, false
	}
	return s.validBanIP(relay.ExtractClientIP(conn.RemoteAddr()))
}

// isBanned reports whether conn's client IP is currently banned.
func (s *Server) isBanned(conn net.Conn) bool {
	ip, ok := s.clientIPForBan(conn)
	if !ok {
		return false
	}
	return s.isBannedIP(ip)
}

// isBannedIP reports whether ip is currently banned.
func (s *Server) isBannedIP(ip netip.Addr) bool {
	ip, ok := s.validBanIP(ip)
	if !ok {
		return false
	}
	now := time.Now().Unix()
	b := &s.authBans
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[ip]
	return e != nil && e.bannedUntil > now
}

// noteAuthFailure records a failed authentication from conn's client IP.
func (s *Server) noteAuthFailure(conn net.Conn) {
	ip, ok := s.clientIPForBan(conn)
	if !ok {
		return
	}
	s.noteAuthFailureIP(ip)
}

// noteAuthFailureIP records a failed authentication from client IP (used by TCP and UDP handlers).
func (s *Server) noteAuthFailureIP(ip netip.Addr) {
	ip, ok := s.validBanIP(ip)
	if !ok {
		return
	}
	now := time.Now().Unix()
	window := int64(max(1, s.cfg.InvalidAccessWindow))
	limit := max(1, s.cfg.InvalidAccessCount)
	b := &s.authBans
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[netip.Addr]*authBanEntry)
	}
	if now >= b.sweepAt || len(b.entries) >= authBanMaxEntries {
		for k, e := range b.entries {
			if e.bannedUntil <= now && now-e.windowStart >= window {
				delete(b.entries, k)
			}
		}
		b.sweepAt = now + 60
		if len(b.entries) >= authBanMaxEntries {
			return // under a huge distributed scan, stop tracking new IPs rather than grow
		}
	}
	e := b.entries[ip]
	if e == nil {
		e = &authBanEntry{windowStart: now}
		b.entries[ip] = e
	}
	if e.bannedUntil > now {
		return
	}
	if now-e.windowStart >= window {
		e.windowStart, e.failures = now, 0
	}
	e.failures++
	if e.failures >= limit {
		e.bannedUntil = now + int64(max(1, s.cfg.InvalidAccessBanSec))
		e.failures = 0
		e.windowStart = now
		logger.Warnf("[node %d] banned %s for %ds after %d failed authentications in %ds",
			s.cfg.NodeID, ip, s.cfg.InvalidAccessBanSec, limit, window)
	}
}
