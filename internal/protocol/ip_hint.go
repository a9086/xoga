package protocol

import (
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipHintSlots           = 1 << 15 // power of two; 32768 * 8 bytes = 256 KiB lock-free table (keeps hit rate high with ~20k client IPs)
	hotRingSize           = 1024    // 1024 * 4 bytes = 4 KiB L1-resident active user index ring (supports 1000+ active users/node)
	udpInlineHotSlots     = 8       // max HotRing slots tested inline on the UDP ReadFrom goroutine before offloading
	udpColdScanRatePerSec = 32      // max failed full-table UDP key scans per second per node
	udpColdScanBurst      = 64      // initial/burst cold-scan budget (legitimate user matches refund their token)
	udpColdTokenScale     = int64(time.Second) / udpColdScanRatePerSec
	udpColdMaxTokens      = udpColdScanBurst * udpColdTokenScale
)

// ipHintCache is a zero-allocation, lock-free direct-mapped cache mapping client IP -> user slice index.
// When unique client IPs are visible (direct / ProxyProtocol / X-Forwarded-For), repeat connections
// authenticate in O(1) (1 cipher op).
type ipHintCache struct {
	slots [ipHintSlots]atomic.Uint64
}

func ipTag32(ip netip.Addr) uint32 {
	b := ip.As16()
	var h uint32 = 2166136261
	for i := 0; i < 16; i++ {
		h ^= uint32(b[i])
		h *= 16777619
	}
	if h == 0 {
		h = 1
	}
	return h
}

func (c *ipHintCache) Lookup(ip netip.Addr) (int, bool) {
	if !ip.IsValid() {
		return 0, false
	}
	tag := ipTag32(ip)
	packed := c.slots[tag&(ipHintSlots-1)].Load()
	if packed == 0 || uint32(packed>>32) != tag {
		return 0, false
	}
	return int(uint32(packed)), true
}

func (c *ipHintCache) Store(ip netip.Addr, idx int) {
	if !ip.IsValid() || idx < 0 {
		return
	}
	tag := ipTag32(ip)
	packed := (uint64(tag) << 32) | uint64(uint32(idx))
	c.slots[tag&(ipHintSlots-1)].Store(packed)
}

// hotUserRing caches up to 256 recently active user indices in a 1 KiB L1-cache-resident lock-free array.
// Crucial for L4 TCP transit relays where thousands of connections from 50-150 active users arrive
// sharing the exact same relay source IP (so IP-based hints collide): reduces 5,000+ user scans to ~25 checks
// with zero atomic writes once active users are resident in the ring.
type hotUserRing struct {
	slots  [hotRingSize]atomic.Int32 // stores idx+1 (0 means empty)
	cursor atomic.Uint32
}

func (r *hotUserRing) Promote(idx int) {
	if idx < 0 {
		return
	}
	target := int32(idx + 1)
	for i := 0; i < hotRingSize; i++ {
		v := r.slots[i].Load()
		if v == target {
			return // already resident -> avoid cache-line write invalidation across cores!
		}
		if v == 0 {
			if r.slots[i].CompareAndSwap(0, target) {
				return
			}
		}
	}
	pos := r.cursor.Add(1) & (hotRingSize - 1)
	r.slots[pos].Store(target)
}

// Touch moves a matched slot halfway toward the front when slot >= 4 so actively
// connecting users stay in the first few L1 slots instead of scanning hundreds of
// cold slots behind a shared exit IP. Never writes 0 before a non-zero slot.
func (r *hotUserRing) Touch(slot int) {
	if slot < 4 || slot >= hotRingSize {
		return
	}
	cur := r.slots[slot].Load()
	if cur == 0 {
		return
	}
	dst := slot >> 1
	prev := r.slots[dst].Swap(cur)
	if prev != 0 && prev != cur {
		r.slots[slot].Store(prev)
	}
}

func (r *hotUserRing) Reset() {
	for i := 0; i < hotRingSize; i++ {
		r.slots[i].Store(0)
	}
}

// udpColdScanLimiter bounds both concurrency and sustained CPU rate of full-table
// UDP multi-user decryption scans when incoming datagrams miss ipHints and top HotRing slots.
// Legitimate cold users refund their token immediately upon authentication, while spoofed
// garbage UDP floods are shed in O(1) without stalling active users' DNS/QUIC packets.
type udpColdScanLimiter struct {
	mu       sync.Mutex
	initDone bool
	tokens   int64
	lastNano int64
	inFlight atomic.Int32
}

func maxUDPColdScanWorkers() int32 {
	n := runtime.NumCPU()
	if n < 2 {
		return 2
	}
	if n > 4 {
		return 4
	}
	return int32(n)
}

func (l *udpColdScanLimiter) Acquire() bool {
	maxW := maxUDPColdScanWorkers()
	if l.inFlight.Load() >= maxW {
		return false
	}
	now := time.Now().UnixNano()
	l.mu.Lock()
	if !l.initDone {
		l.initDone = true
		l.tokens = udpColdMaxTokens
		l.lastNano = now
	} else if elapsed := now - l.lastNano; elapsed > 0 {
		if elapsed >= udpColdMaxTokens {
			l.tokens = udpColdMaxTokens
		} else {
			l.tokens = min(udpColdMaxTokens, l.tokens+elapsed)
		}
		l.lastNano = now
	}
	if l.tokens < udpColdTokenScale || l.inFlight.Load() >= maxW {
		l.mu.Unlock()
		return false
	}
	l.tokens -= udpColdTokenScale
	l.inFlight.Add(1)
	l.mu.Unlock()
	return true
}

func (l *udpColdScanLimiter) Release(matched bool) {
	l.inFlight.Add(-1)
	if matched {
		l.mu.Lock()
		l.tokens = min(udpColdMaxTokens, l.tokens+udpColdTokenScale)
		l.mu.Unlock()
	}
}
