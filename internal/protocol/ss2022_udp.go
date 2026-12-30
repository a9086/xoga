package protocol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/stats"
)

// Shadowsocks 2022 UDP (SIP022, AES-GCM methods).
//
// Client -> server packet:
//
//	AES-ECB(PSK, sessionID(8) | packetID(8))            separate header
//	[AES-ECB(iPSK, BLAKE3(uPSK)[:16] XOR header)]       identity header, multi-user (EIH) only
//	AEAD(SessionKey(uPSK, sessionID), nonce=header[4:16],
//	     type=0 | timestamp(8) | padLen(2) | padding | SOCKS addr | payload)
//
// Server -> client uses the server's own session ID, type=1, and carries the client session ID
// after the timestamp; the separate header is encrypted with the user's PSK.

const (
	ss22HeaderTypeClient = 0
	ss22HeaderTypeServer = 1
	ss22MaxTimeDiff      = 30
	ss22MaxSessions      = 4096
	ss22WindowSize       = 1024
)

var errSS22Replay = errors.New("shadowsocks 2022: replayed or too old packet id")

// ss22Window is a sliding-window replay filter over packet IDs (like WireGuard/sing-shadowsocks).
type ss22Window struct {
	mu   sync.Mutex
	last uint64
	bits [ss22WindowSize / 64]uint64
}

func (w *ss22Window) check(id uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if id > w.last {
		return true
	}
	if w.last-id >= ss22WindowSize {
		return false
	}
	bit := id % ss22WindowSize
	return w.bits[bit/64]&(1<<(bit%64)) == 0
}

func (w *ss22Window) add(id uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if id > w.last {
		diff := id - w.last
		if diff >= ss22WindowSize {
			w.bits = [ss22WindowSize / 64]uint64{}
		} else {
			for i := w.last + 1; i <= id; i++ {
				b := i % ss22WindowSize
				w.bits[b/64] &^= 1 << (b % 64)
			}
		}
		w.last = id
	}
	bit := id % ss22WindowSize
	w.bits[bit/64] |= 1 << (bit % 64)
}

// ss22Session is the state of one client UDP session (identified by its session ID).
type ss22Session struct {
	user       *stats.UserEntry
	masterKey  []byte       // uPSK
	userBlock  cipher.Block // AES(uPSK): encrypts reply separate headers
	clientSID  uint64
	clientAEAD cipher.AEAD
	window     ss22Window

	serverSID  uint64
	serverAEAD cipher.AEAD
	packetID   atomic.Uint64

	lastSeen atomic.Int64

	// Per-session FIFO so packets of one client session are forwarded in arrival order
	// (games / QUIC suffer from reordering) while slow DNS for one session never blocks others.
	// Guarded by the server loop's mu.
	queue chan ss22Pkt
}

type ss22Pkt struct {
	clientAddr net.Addr
	clientIP   netip.Addr
	host       string
	port       uint16
	payload    []byte
}

const ss22QueueLen = 256

func newSS22Session(cs ssCipherSpec, user *stats.UserEntry, mk []byte, blk cipher.Block, clientSID uint64, clientAEAD cipher.AEAD) (*ss22Session, error) {
	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	var key [32]byte
	deriveSSSubkey(cs, mk, sid[:], key[:cs.keySize])
	aead, err := cs.makeAEAD(key[:cs.keySize])
	if err != nil {
		return nil, err
	}
	s := &ss22Session{
		user:       user,
		masterKey:  mk,
		userBlock:  blk,
		clientSID:  clientSID,
		clientAEAD: clientAEAD,
		serverSID:  binary.BigEndian.Uint64(sid[:]),
		serverAEAD: aead,
	}
	s.lastSeen.Store(time.Now().UnixNano())
	return s, nil
}

// sealReply builds an encrypted server->client packet carrying payload from src.
func (s *ss22Session) sealReply(src *net.UDPAddr, payload []byte) []byte {
	ip4 := src.IP.To4()
	ip16 := src.IP.To16()
	if ip4 == nil && ip16 == nil {
		return nil
	}
	out := make([]byte, 16, 16+1+8+8+2+19+len(payload)+16)
	binary.BigEndian.PutUint64(out[0:8], s.serverSID)
	binary.BigEndian.PutUint64(out[8:16], s.packetID.Add(1)-1)

	plain := make([]byte, 0, 1+8+8+2+19+len(payload))
	plain = append(plain, ss22HeaderTypeServer)
	plain = binary.BigEndian.AppendUint64(plain, uint64(time.Now().Unix()))
	plain = binary.BigEndian.AppendUint64(plain, s.clientSID)
	plain = binary.BigEndian.AppendUint16(plain, 0) // no padding
	if ip4 != nil {
		plain = append(plain, 0x01)
		plain = append(plain, ip4...)
	} else {
		plain = append(plain, 0x04)
		plain = append(plain, ip16...)
	}
	plain = binary.BigEndian.AppendUint16(plain, uint16(src.Port))
	plain = append(plain, payload...)

	var nonce [12]byte
	copy(nonce[:], out[4:16])
	out = s.serverAEAD.Seal(out, nonce[:], plain, nil)
	s.userBlock.Encrypt(out[:16], out[:16])
	return out
}

type ss22NATKey struct {
	clientSID uint64
	routeKey  string
}

type ss22NAT struct {
	natConn net.PacketConn
	sess    *ss22Session
	slotID  uint64
}

// serveSS2022UDP is the SS2022 counterpart of serveShadowsocksUDP.
func (s *Server) serveSS2022UDP(pc net.PacketConn) {
	cs := s.ssSpec
	idle := s.udpIdleDur(10*time.Second, 60*time.Second)

	var mu sync.Mutex
	sessions := make(map[uint64]*ss22Session) // client session ID -> state
	nats := make(map[ss22NATKey]*ss22NAT)
	workers := make(chan struct{}, 1024) // bound on concurrently active session workers
	stopCh := make(chan struct{})
	var workerWG sync.WaitGroup
	lastSweep := time.Now()

	defer func() {
		close(stopCh)
		workerWG.Wait()
		mu.Lock()
		for _, n := range nats {
			_ = n.natConn.Close()
		}
		nats = nil
		sessions = nil
		mu.Unlock()
	}()

	userBlockOf := func(u *SSUserEntry) cipher.Block {
		if u.UserBlock != nil {
			return u.UserBlock
		}
		b, err := aes.NewCipher(u.MasterKey)
		if err != nil {
			return nil
		}
		return b
	}

	sweep := func() {
		now := time.Now()
		if now.Sub(lastSweep) < 10*time.Second {
			return
		}
		lastSweep = now
		mu.Lock()
		for id, st := range sessions {
			if now.Sub(time.Unix(0, st.lastSeen.Load())) > 2*idle {
				delete(sessions, id)
			}
		}
		mu.Unlock()
	}

	pipeReply := func(nk ss22NATKey, n *ss22NAT, clientAddr *atomic.Pointer[net.Addr]) {
		defer func() {
			_ = n.natConn.Close()
			n.sess.user.ReleaseUDPSession(n.slotID)
			mu.Lock()
			if nats != nil && nats[nk] == n {
				delete(nats, nk)
			}
			mu.Unlock()
		}()
		nextWait := idle
		var fastTimeouts int
		for {
			if n.sess.user.IsDisabled() {
				return
			}
			_ = n.natConn.SetReadDeadline(time.Now().Add(nextWait))
			readStart := time.Now()
			nr, raddr, rbuf, bp, err := relay.ReadPacketZeroIdle(n.natConn)
			if err != nil {
				if isNetTimeoutErr(err) && !n.sess.user.IsDisabled() {
					if isFastTimeout(time.Since(readStart), nextWait) {
						fastTimeouts++
						if fastTimeouts >= 2 {
							return
						}
					} else {
						fastTimeouts = 0
					}
					if rem, ok := remainingIdleWait(&n.sess.lastSeen, idle); ok {
						nextWait = rem
						continue
					}
				}
				return
			}
			fastTimeouts = 0
			nextWait = idle
			ua, ok := raddr.(*net.UDPAddr)
			if !ok || ua.IP == nil {
				bufpool.Put(bp)
				continue
			}
			n.sess.lastSeen.Store(time.Now().UnixNano())
			if ul := n.sess.user.EffectiveLimiter(); ul != nil {
				ul.Wait(nr)
			}
			s.tracker.NodeLimiter.Wait(nr)
			n.sess.user.AddDownload(int64(nr))
			out := n.sess.sealReply(ua, rbuf[:nr])
			bufpool.Put(bp)
			if out == nil {
				continue
			}
			if ca := clientAddr.Load(); ca != nil {
				_, _ = pc.WriteTo(out, *ca)
			}
		}
	}

	// Remember the latest client address per session so replies follow NAT rebinding.
	var addrMu sync.Mutex
	clientAddrs := make(map[uint64]*atomic.Pointer[net.Addr])
	addrFor := func(sid uint64, a net.Addr) *atomic.Pointer[net.Addr] {
		addrMu.Lock()
		defer addrMu.Unlock()
		p, ok := clientAddrs[sid]
		if !ok {
			if len(clientAddrs) > ss22MaxSessions*2 {
				clientAddrs = make(map[uint64]*atomic.Pointer[net.Addr])
			}
			p = &atomic.Pointer[net.Addr]{}
			clientAddrs[sid] = p
		}
		p.Store(&a)
		return p
	}

	dispatch := func(clientAddr net.Addr, clientIP netip.Addr, sess *ss22Session, host string, port uint16, payload []byte) {
		route := s.aclEng.Load().DecideForNode(s.cfg.NodeID, host, port, "", "")
		if route.Action == acl.ActionBlock {
			return
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer rcancel()
		dst, err := relay.ResolveUDPTargetForRoute(rctx, host, port, route, s.dnsRes)
		if err != nil {
			return
		}
		nk := ss22NATKey{clientSID: sess.clientSID, routeKey: udpRouteKey(route, dst.IP.To4() == nil)}
		ap := addrFor(sess.clientSID, clientAddr)

		mu.Lock()
		if nats == nil {
			mu.Unlock()
			return
		}
		n := nats[nk]
		if n != nil && n.sess != sess {
			// Same session ID re-established by a different user/key: never cross sessions.
			delete(nats, nk)
			_ = n.natConn.Close()
			n = nil
		}
		if n == nil && len(nats) >= 2048 {
			mu.Unlock()
			return
		}
		mu.Unlock()

		if n == nil {
			natPC, derr := relay.DialUDPForRoute(rctx, route, dst.IP.To4() == nil, s.dnsRes)
			if derr != nil {
				return
			}
			slot, aerr := sess.user.AcquireUDPSession(clientIP, s.tracker.IPTTLSeconds(), s.tracker.RedisLimiter(), natPC)
			if aerr != nil {
				_ = natPC.Close()
				return
			}
			mu.Lock()
			if nats == nil {
				mu.Unlock()
				_ = natPC.Close()
				sess.user.ReleaseUDPSession(slot)
				return
			}
			if existing := nats[nk]; existing != nil && existing.sess == sess {
				mu.Unlock()
				_ = natPC.Close()
				sess.user.ReleaseUDPSession(slot)
				n = existing
			} else {
				n = &ss22NAT{natConn: natPC, sess: sess, slotID: slot}
				nats[nk] = n
				mu.Unlock()
				go pipeReply(nk, n, ap)
			}
		}

		if ul := sess.user.EffectiveLimiter(); ul != nil {
			ul.Wait(len(payload))
		}
		s.tracker.NodeLimiter.Wait(len(payload))
		sess.user.AddUpload(int64(len(payload)))
		if sess.user.IsDisabled() {
			return
		}
		_, _ = n.natConn.WriteTo(payload, dst)
	}

	enqueueDecoded := func(clientAddr net.Addr, clientIP netip.Addr, sess *ss22Session, plain []byte) {
		if sess == nil || sess.user == nil || sess.user.IsDisabled() {
			return
		}
		// type | timestamp | padLen | padding | SOCKS addr | payload
		if len(plain) < 1+8+2 || plain[0] != ss22HeaderTypeClient {
			return
		}
		ts := int64(binary.BigEndian.Uint64(plain[1:9]))
		if math.Abs(float64(time.Now().Unix()-ts)) > ss22MaxTimeDiff {
			return
		}
		padLen := int(binary.BigEndian.Uint16(plain[9:11]))
		rest := plain[11:]
		if padLen > len(rest) {
			return
		}
		pr := bytes.NewReader(rest[padLen:])
		host, port, perr := parseSOCKS5Addr(pr)
		if perr != nil {
			return
		}
		payload := rest[len(rest)-pr.Len():]

		job := ss22Pkt{clientAddr: clientAddr, clientIP: clientIP, host: host, port: port, payload: payload}
		mu.Lock()
		if sessions == nil {
			mu.Unlock()
			return
		}
		q := sess.queue
		startWorker := false
		if q == nil {
			select {
			case workers <- struct{}{}:
				q = make(chan ss22Pkt, ss22QueueLen)
				sess.queue = q
				startWorker = true
				workerWG.Add(1)
			default:
			}
		}
		if q != nil {
			select {
			case q <- job:
			default: // queue full: drop like a congested UDP link
			}
		}
		mu.Unlock()
		if startWorker {
			go func(st *ss22Session, q chan ss22Pkt) {
				defer func() {
					<-workers
					workerWG.Done()
				}()
				timer := time.NewTimer(idle)
				defer timer.Stop()
				for {
					select {
					case <-stopCh:
						return
					case p := <-q:
						dispatch(p.clientAddr, p.clientIP, st, p.host, p.port, p.payload)
						if !timer.Stop() {
							select {
							case <-timer.C:
							default:
							}
						}
						timer.Reset(idle)
					case <-timer.C:
						mu.Lock()
						if len(q) > 0 {
							mu.Unlock()
							timer.Reset(idle)
							continue
						}
						st.queue = nil
						mu.Unlock()
						return
					}
				}
			}(sess, q)
		}
	}

	// tryAuthUser attempts to authenticate one SS-2022 UDP packet against candidate u.
	// Returns (sess, plain, stopOrHandled): stopOrHandled is true on auth match OR replay drop.
	tryAuthUser := func(u *SSUserEntry, rawHdr []byte, preDecHdr [16]byte, hasPreDecHdr bool, body []byte) (*ss22Session, []byte, bool) {
		blk := userBlockOf(u)
		if blk == nil {
			return nil, nil, false
		}
		var h [16]byte
		if hasPreDecHdr {
			h = preDecHdr
		} else {
			blk.Decrypt(h[:], rawHdr)
		}
		sid := binary.BigEndian.Uint64(h[0:8])
		pid := binary.BigEndian.Uint64(h[8:16])

		mu.Lock()
		if sessions == nil {
			mu.Unlock()
			return nil, nil, true
		}
		st := sessions[sid]
		mu.Unlock()

		var aead cipher.AEAD
		if st != nil && bytes.Equal(st.masterKey, u.MasterKey) && st.user == u.User {
			aead = st.clientAEAD
		} else {
			var key [32]byte
			deriveSSSubkey(cs, u.MasterKey, h[0:8], key[:cs.keySize])
			var aerr error
			if aead, aerr = cs.makeAEAD(key[:cs.keySize]); aerr != nil {
				return nil, nil, false
			}
			st = nil
		}
		if st != nil && !st.window.check(pid) {
			return nil, nil, true // replay on established session: drop without banning IP
		}
		var nonce [12]byte
		copy(nonce[:], h[4:16])
		dec, oerr := aead.Open(nil, nonce[:], body, nil)
		if oerr != nil {
			return nil, nil, false
		}
		if st == nil {
			mu.Lock()
			if sessions == nil || len(sessions) >= ss22MaxSessions {
				mu.Unlock()
				return nil, nil, true
			}
			mu.Unlock()
			ns, nerr := newSS22Session(cs, u.User, u.MasterKey, blk, sid, aead)
			if nerr != nil {
				return nil, nil, true
			}
			mu.Lock()
			if sessions == nil {
				mu.Unlock()
				return nil, nil, true
			}
			if cur := sessions[sid]; cur != nil && cur.user == u.User && bytes.Equal(cur.masterKey, u.MasterKey) {
				ns = cur
			} else {
				sessions[sid] = ns
			}
			mu.Unlock()
			st = ns
		}
		if !st.window.check(pid) {
			return nil, nil, true
		}
		st.window.add(pid)
		st.lastSeen.Store(time.Now().UnixNano())
		return st, dec, true
	}

	bp := bufpool.Get(bufpool.MaxUDPSize)
	buf := *bp
	defer bufpool.Put(bp)
	var hdr, eih [16]byte

	for {
		nr, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		sweep()
		if nr < 32 {
			continue
		}
		clientIP := relay.ExtractClientIP(clientAddr)
		if s.isBannedIP(clientIP) {
			continue
		}
		idx := s.userIdx.Load()
		if idx == nil || len(idx.SSUsers) == 0 {
			continue
		}
		pkt := buf[:nr]
		multi := len(s.ssPSK) > 0 && s.ssPSKBlk != nil
		body := pkt[16:]
		if multi {
			body = pkt[32:]
		}
		if len(body) < 16+1+8+2 {
			continue
		}

		// Multi-user EIH mode: O(1) identity lookup with zero allocations.
		if multi {
			s.ssPSKBlk.Decrypt(hdr[:], pkt[:16])
			s.ssPSKBlk.Decrypt(eih[:], pkt[16:32])
			for i := range eih {
				eih[i] ^= hdr[i]
			}
			e := idx.SSEIHMap[eih]
			if e == nil {
				s.noteAuthFailureIP(clientIP)
				continue
			}
			sess, plain, handled := tryAuthUser(e, pkt[:16], hdr, true, body)
			if !handled {
				s.noteAuthFailureIP(clientIP)
				continue
			}
			if sess != nil {
				enqueueDecoded(clientAddr, clientIP, sess, plain)
			}
			continue
		}

		// Non-EIH mode (no server_key): O(1) ipHints + top L1 HotRing inline fast path,
		// with bounded rate-limited worker offload for cold full-table scans.
		var zeroHdr [16]byte
		hintTested := -1
		var inlineHot [udpInlineHotSlots]int
		inlineHotN := 0
		wasInlineTested := func(uIdx int) bool {
			if uIdx == hintTested {
				return true
			}
			for k := 0; k < inlineHotN; k++ {
				if inlineHot[k] == uIdx {
					return true
				}
			}
			return false
		}

		var sess *ss22Session
		var plain []byte
		handled := false

		if hintIdx, ok := s.ipHints.Lookup(clientIP); ok && hintIdx < len(idx.SSUsers) {
			hintTested = hintIdx
			sess, plain, handled = tryAuthUser(&idx.SSUsers[hintIdx], pkt[:16], zeroHdr, false, body)
		}
		if !handled {
			for slot := 0; slot < udpInlineHotSlots; slot++ {
				enc := int(idx.HotRing.slots[slot].Load())
				if enc == 0 {
					break
				}
				uIdx := enc - 1
				if uIdx < 0 || uIdx >= len(idx.SSUsers) || wasInlineTested(uIdx) {
					continue
				}
				inlineHot[inlineHotN] = uIdx
				inlineHotN++
				sess, plain, handled = tryAuthUser(&idx.SSUsers[uIdx], pkt[:16], zeroHdr, false, body)
				if handled {
					if sess != nil {
						s.ipHints.Store(clientIP, uIdx)
						idx.HotRing.Touch(slot)
					}
					break
				}
			}
		}
		if handled {
			if sess != nil {
				enqueueDecoded(clientAddr, clientIP, sess, plain)
			}
			continue
		}

		if len(idx.SSUsers) <= udpInlineHotSlots {
			for i := range idx.SSUsers {
				if wasInlineTested(i) {
					continue
				}
				sess, plain, handled = tryAuthUser(&idx.SSUsers[i], pkt[:16], zeroHdr, false, body)
				if handled {
					if sess != nil {
						s.ipHints.Store(clientIP, i)
						idx.HotRing.Promote(i)
					}
					break
				}
			}
			if !handled {
				s.noteAuthFailureIP(clientIP)
				continue
			}
			if sess != nil {
				enqueueDecoded(clientAddr, clientIP, sess, plain)
			}
			continue
		}

		if !s.udpColdScan.Acquire() {
			s.noteAuthFailureIP(clientIP)
			continue
		}
		pktBp := bufpool.Get(nr)
		pktCopy := (*pktBp)[:nr]
		copy(pktCopy, pkt)
		testedHint := hintTested
		testedHot := inlineHot
		testedHotN := inlineHotN
		snapIdx := idx

		workerWG.Add(1)
		go func(ca net.Addr, cip netip.Addr, rawPkt []byte, rawBp *[]byte) {
			matched := false
			defer func() {
				bufpool.Put(rawBp)
				s.udpColdScan.Release(matched)
				workerWG.Done()
			}()

			var tested [256]uint64
			markT := func(uIdx int) {
				if uIdx >= 0 && uIdx < 256*64 {
					tested[uIdx>>6] |= uint64(1) << (uint(uIdx) & 63)
				}
			}
			wasT := func(uIdx int) bool {
				if uIdx >= 0 && uIdx < 256*64 {
					return (tested[uIdx>>6] & (uint64(1) << (uint(uIdx) & 63))) != 0
				}
				return false
			}
			if testedHint >= 0 {
				markT(testedHint)
			}
			for k := 0; k < testedHotN; k++ {
				markT(testedHot[k])
			}

			wBody := rawPkt[16:]
			var wSess *ss22Session
			var wPlain []byte
			wHandled := false

			for slot := udpInlineHotSlots; slot < hotRingSize; slot++ {
				enc := int(snapIdx.HotRing.slots[slot].Load())
				if enc == 0 {
					break
				}
				uIdx := enc - 1
				if uIdx < 0 || uIdx >= len(snapIdx.SSUsers) || wasT(uIdx) {
					continue
				}
				markT(uIdx)
				wSess, wPlain, wHandled = tryAuthUser(&snapIdx.SSUsers[uIdx], rawPkt[:16], zeroHdr, false, wBody)
				if wHandled {
					matched = true
					if wSess != nil {
						s.ipHints.Store(cip, uIdx)
						snapIdx.HotRing.Touch(slot)
					}
					break
				}
			}
			if !wHandled {
				for i := range snapIdx.SSUsers {
					if wasT(i) {
						continue
					}
					wSess, wPlain, wHandled = tryAuthUser(&snapIdx.SSUsers[i], rawPkt[:16], zeroHdr, false, wBody)
					if wHandled {
						matched = true
						if wSess != nil {
							s.ipHints.Store(cip, i)
							snapIdx.HotRing.Promote(i)
						}
						break
					}
				}
			}
			if !wHandled {
				s.noteAuthFailureIP(cip)
				return
			}
			if wSess != nil {
				enqueueDecoded(ca, cip, wSess, wPlain)
			}
		}(clientAddr, clientIP, pktCopy, pktBp)
	}
}
