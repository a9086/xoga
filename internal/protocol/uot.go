package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/stats"
)

// isUoTTarget reports whether a stream's destination is sing-box UDP-over-TCP
// (`udp_over_tcp` on Shadowsocks / Trojan / VLESS / VMess / AnyTLS outbounds).
func isUoTTarget(host string) (bool, bool) {
	switch host {
	case uotMagicV2:
		return true, true
	case uotMagicLegacy:
		return true, false
	}
	return false, false
}

// serveUoT implements sing-box UDP-over-TCP v1 & v2 on any authenticated stream.
func (s *Server) serveUoT(st net.Conn, user *stats.UserEntry, isV2 bool) {
	var isConnect bool
	var fixedHost string
	var fixedPort uint16

	if isV2 {
		var hdr [1]byte
		if _, err := io.ReadFull(st, hdr[:]); err != nil {
			return
		}
		isConnect = hdr[0] != 0
		var err error
		fixedHost, fixedPort, err = parseSOCKS5Addr(st)
		if err != nil {
			return
		}
	}

	idleDur := s.udpIdleDur(10*time.Second, 60*time.Second)

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var writeMu sync.Mutex
	writeFrameToStream := func(b []byte) error {
		writeMu.Lock()
		_, err := st.Write(b)
		writeMu.Unlock()
		return err
	}

	var sockMu sync.Mutex
	sockets := make(map[string]net.PacketConn)
	streamClosed := false
	var wg sync.WaitGroup

	closeAllSockets := func() {
		sockMu.Lock()
		streamClosed = true
		for _, pc := range sockets {
			_ = pc.Close()
		}
		sockets = nil
		sockMu.Unlock()
	}

	startReader := func(key string, pc net.PacketConn) {
		wg.Add(1)
		go func() {
			defer func() {
				_ = pc.Close()
				sockMu.Lock()
				remaining := 0
				if sockets != nil && sockets[key] == pc {
					delete(sockets, key)
					remaining = len(sockets)
				}
				wasClosed := streamClosed
				sockMu.Unlock()
				if !wasClosed && remaining == 0 {
					_ = st.Close()
				}
				wg.Done()
			}()
			bp := bufpool.Get(bufpool.MaxUDPSize)
			buf := *bp
			defer bufpool.Put(bp)

			nextWait := idleDur
			var fastTimeouts int
			for {
				if user.IsDisabled() {
					_ = st.Close()
					return
				}
				_ = pc.SetReadDeadline(time.Now().Add(nextWait))
				readStart := time.Now()
				n, raddr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					if isNetTimeoutErr(rerr) && !user.IsDisabled() {
						if isFastTimeout(time.Since(readStart), nextWait) {
							fastTimeouts++
							if fastTimeouts >= 2 {
								return
							}
						} else {
							fastTimeouts = 0
						}
						if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
							nextWait = rem
							continue
						}
					}
					return
				}
				fastTimeouts = 0
				nextWait = idleDur
				ua, ok := raddr.(*net.UDPAddr)
				if !ok || ua == nil || ua.IP == nil {
					continue
				}
				lastActive.Store(time.Now().UnixNano())
				if ul := user.EffectiveLimiter(); ul != nil {
					ul.Wait(n)
				}
				s.tracker.NodeLimiter.Wait(n)
				user.AddDownload(int64(n))

				var frame bytes.Buffer
				if !isConnect && !writeUoTAddr(&frame, ua) {
					continue
				}
				var l2 [2]byte
				binary.BigEndian.PutUint16(l2[:], uint16(n))
				frame.Write(l2[:])
				frame.Write(buf[:n])
				if werr := writeFrameToStream(frame.Bytes()); werr != nil {
					_ = st.Close()
					return
				}
			}
		}()
	}

	getOrDialSocket := func(ctx context.Context, route acl.OutboundTarget, isIPv6 bool) (net.PacketConn, error) {
		key := udpRouteKey(route, isIPv6)
		sockMu.Lock()
		if streamClosed || sockets == nil {
			sockMu.Unlock()
			return nil, net.ErrClosed
		}
		if pc, ok := sockets[key]; ok {
			sockMu.Unlock()
			return pc, nil
		}
		if len(sockets) >= 8 {
			sockMu.Unlock()
			return nil, errors.New("too many UDP route sockets in UoT stream")
		}
		sockMu.Unlock()

		// Dial outside sockMu so slow SOCKS5 UDP ASSOCIATE never blocks sibling goroutines.
		newPC, err := relay.DialUDPForRoute(ctx, route, isIPv6, s.dnsRes)
		if err != nil {
			return nil, err
		}

		sockMu.Lock()
		if streamClosed || sockets == nil {
			sockMu.Unlock()
			_ = newPC.Close()
			return nil, net.ErrClosed
		}
		if existing, ok := sockets[key]; ok {
			sockMu.Unlock()
			_ = newPC.Close()
			return existing, nil
		}
		sockets[key] = newPC
		startReader(key, newPC)
		sockMu.Unlock()
		return newPC, nil
	}

	// For connected UoT v2 mode, resolve & dial up front using the actual target's route and IP family.
	if isConnect && fixedHost != "" {
		initRoute := s.aclEng.Load().DecideForNode(s.cfg.NodeID, fixedHost, fixedPort, "", "")
		if initRoute.Action == acl.ActionBlock {
			return
		}
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		initDst, rerr := relay.ResolveUDPTargetForRoute(dctx, fixedHost, fixedPort, initRoute, s.dnsRes)
		if rerr != nil {
			dcancel()
			return
		}
		_, derr := getOrDialSocket(dctx, initRoute, initDst.IP.To4() == nil)
		dcancel()
		if derr != nil {
			return
		}
	}

	bp := bufpool.Get(bufpool.MaxUDPSize)
	inBuf := *bp
	defer bufpool.Put(bp)

	nextWait := idleDur
	var fastTimeouts int
	for {
		if user.IsDisabled() {
			break
		}
		_ = st.SetReadDeadline(time.Now().Add(nextWait))
		host, port := fixedHost, fixedPort
		var l2 [2]byte
		if !isConnect {
			// Read the first byte (address family) separately so we only retry on timeout
			// when 0 bytes of the frame were consumed; any mid-frame timeout breaks cleanly.
			var af [1]byte
			readStart := time.Now()
			rn, rerr := st.Read(af[:])
			if rn == 0 {
				if isNetTimeoutErr(rerr) && !user.IsDisabled() {
					if isFastTimeout(time.Since(readStart), nextWait) {
						fastTimeouts++
						if fastTimeouts >= 2 {
							break
						}
					} else {
						fastTimeouts = 0
					}
					if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
						nextWait = rem
						continue
					}
				}
				break
			}
			fastTimeouts = 0
			nextWait = idleDur
			_ = st.SetReadDeadline(time.Now().Add(idleDur))
			var aerr error
			host, port, aerr = readUoTAddrWithAF(st, af[0])
			if aerr != nil {
				break
			}
			if _, err := io.ReadFull(st, l2[:]); err != nil {
				break
			}
		} else {
			readStart := time.Now()
			rn, rerr := st.Read(l2[:1])
			if rn == 0 {
				if isNetTimeoutErr(rerr) && !user.IsDisabled() {
					if isFastTimeout(time.Since(readStart), nextWait) {
						fastTimeouts++
						if fastTimeouts >= 2 {
							break
						}
					} else {
						fastTimeouts = 0
					}
					if rem, ok := remainingIdleWait(&lastActive, idleDur); ok {
						nextWait = rem
						continue
					}
				}
				break
			}
			fastTimeouts = 0
			nextWait = idleDur
			_ = st.SetReadDeadline(time.Now().Add(idleDur))
			if _, err := io.ReadFull(st, l2[1:]); err != nil {
				break
			}
		}
		pktLen := int(binary.BigEndian.Uint16(l2[:]))
		if pktLen > len(inBuf) {
			break
		}
		if pktLen > 0 {
			if _, err := io.ReadFull(st, inBuf[:pktLen]); err != nil {
				break
			}
		}
		lastActive.Store(time.Now().UnixNano())

		route := s.aclEng.Load().DecideForNode(s.cfg.NodeID, host, port, "", "")
		if route.Action == acl.ActionBlock {
			continue
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		dstAddr, err := relay.ResolveUDPTargetForRoute(rctx, host, port, route, s.dnsRes)
		if err != nil {
			rcancel()
			continue
		}
		udpConn, derr := getOrDialSocket(rctx, route, dstAddr.IP.To4() == nil)
		rcancel()
		if derr != nil {
			continue
		}

		if ul := user.EffectiveLimiter(); ul != nil {
			ul.Wait(pktLen)
		}
		s.tracker.NodeLimiter.Wait(pktLen)
		user.AddUpload(int64(pktLen))
		_, _ = udpConn.WriteTo(inBuf[:pktLen], dstAddr)
	}

	closeAllSockets()
	wg.Wait()
}

// prefixedConn replays already-consumed bytes before reading from the connection.
type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}
