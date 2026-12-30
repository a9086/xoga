package protocol

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	singlog "github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/logger"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/stats"
	"github.com/xmg665/xoga/internal/transport"
)

// tuicTLS adapts a crypto/tls config to sing's aTLS.ServerConfig. sing-quic
// only needs STDConfig() and HandshakeTimeout() for QUIC listeners.
type tuicTLS struct{ cfg *tls.Config }

func (t *tuicTLS) ServerName() string                  { return t.cfg.ServerName }
func (t *tuicTLS) SetServerName(string)                {}
func (t *tuicTLS) NextProtos() []string                { return t.cfg.NextProtos }
func (t *tuicTLS) SetNextProtos(p []string)            { t.cfg.NextProtos = p }
func (t *tuicTLS) HandshakeTimeout() time.Duration     { return 10 * time.Second }
func (t *tuicTLS) SetHandshakeTimeout(time.Duration)   {}
func (t *tuicTLS) STDConfig() (*aTLS.STDConfig, error) { return t.cfg, nil }
func (t *tuicTLS) Client(net.Conn) (aTLS.Conn, error)  { return nil, errors.New("server only") }
func (t *tuicTLS) Clone() aTLS.Config                  { return &tuicTLS{cfg: t.cfg.Clone()} }
func (t *tuicTLS) Start() error                        { return nil }
func (t *tuicTLS) Close() error                        { return nil }
func (t *tuicTLS) Server(net.Conn) (aTLS.Conn, error)  { return nil, errors.New("quic only") }
func (t *tuicTLS) ServerHandshake(context.Context, net.Conn) (aTLS.Conn, error) {
	return nil, errors.New("quic only")
}

// tuicState holds the running TUIC service.
type tuicState struct {
	mu     sync.Mutex
	svc    *tuic.Service[*stats.UserEntry]
	pc     net.PacketConn
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *Server) startTUIC(addr string) error {
	tp, err := transport.BuildTLSConfigWithALPN(s.cfg, s.spec.ServerName, []string{"h3"})
	if err != nil {
		return fmt.Errorf("init tuic TLS: %w", err)
	}
	tlsCfg := tp.Config().Clone()
	tlsCfg.MinVersion = tls.VersionTLS13
	if len(s.cfg.TUICALPN) > 0 {
		tlsCfg.NextProtos = s.cfg.TUICALPN
	} else {
		tlsCfg.NextProtos = []string{"h3"}
	}

	cc := s.cfg.TUICCongestionControl
	if s.spec.TUICCongestionControl != "" && cc == "" {
		cc = s.spec.TUICCongestionControl
	}
	if cc == "" {
		cc = "cubic" // heki / sing-box default
	}
	zeroRTT := true // heki default
	if s.cfg.TUICZeroRTTSet {
		zeroRTT = s.cfg.TUICZeroRTT
	} else if s.spec.TUICZeroRTTSet {
		zeroRTT = s.spec.TUICZeroRTT
	}
	idle := time.Duration(s.cfg.TUICMaxIdleSec) * time.Second
	if idle <= 0 {
		idle = 15 * time.Second
	}
	qopts := qtls.QUICOptions{
		IdleTimeout:             idle,
		StreamReceiveWindow:     s.cfg.TUICStreamWindow,
		ConnectionReceiveWindow: s.cfg.TUICConnWindow,
	}
	if qopts.StreamReceiveWindow == 0 {
		qopts.StreamReceiveWindow = 6 << 20
	}
	if qopts.ConnectionReceiveWindow == 0 {
		qopts.ConnectionReceiveWindow = 15 << 20
	}
	ctx, cancel := context.WithCancel(context.Background())
	svc, err := tuic.NewService[*stats.UserEntry](tuic.ServiceOptions{
		Context:           ctx,
		Logger:            singlog.NOP(),
		TLSConfig:         &tuicTLS{cfg: tlsCfg},
		CongestionControl: cc,
		AuthTimeout:       time.Duration(s.cfg.TUICAuthTimeoutSec) * time.Second,
		QUICOptions:       qopts,
		ZeroRTTHandshake:  zeroRTT,
		Heartbeat:         time.Duration(s.cfg.TUICHeartbeatSec) * time.Second,
		UDPTimeout:        s.udpIdleDur(10*time.Second, 60*time.Second),
		Handler:           &tuicHandler{s: s},
	})
	if err != nil {
		cancel()
		tp.Close()
		return fmt.Errorf("init tuic: %w", err)
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		cancel()
		tp.Close()
		return fmt.Errorf("listen tuic %s: %w", addr, err)
	}
	st := &tuicState{svc: svc, pc: pc, ctx: ctx, cancel: cancel}
	s.tuic = st
	s.syncTUICUsers(s.userIdx.Load())
	if err := svc.Start(pc); err != nil {
		cancel()
		_ = pc.Close()
		tp.Close()
		s.tuic = nil
		return fmt.Errorf("start tuic: %w", err)
	}
	s.udpConn = pc
	s.tlsProv = tp
	logger.Infof("Inbound started: protocol=tuic addr=%s/udp congestion=%s zero_rtt=%v sni=%s",
		addr, cc, zeroRTT, s.spec.ServerName)
	return nil
}

func (s *Server) closeTUIC() {
	if s.tuic == nil {
		return
	}
	s.tuic.cancel()
	_ = s.tuic.svc.Close()
}

// syncTUICUsers pushes the user list into the TUIC service. TUIC clients
// authenticate with the user's UUID plus a password, which V2Board/Xboard
// set to the same UUID string.
func (s *Server) syncTUICUsers(idx *UserIndex) {
	if s.tuic == nil || idx == nil {
		return
	}
	users := make([]*stats.UserEntry, 0, len(idx.Users))
	uuids := make([][16]byte, 0, len(idx.Users))
	passwords := make([]string, 0, len(idx.Users))
	for _, u := range idx.Users {
		if u == nil || u.IsDisabled() || !u.HasUUID {
			continue
		}
		pw := u.UUID
		if s.cfg.TUICUsePasswd && u.Passwd != "" {
			pw = u.Passwd
		}
		users = append(users, u)
		uuids = append(uuids, u.UUIDBytes)
		passwords = append(passwords, pw)
	}
	s.tuic.mu.Lock()
	s.tuic.svc.UpdateUsers(users, uuids, passwords)
	s.tuic.mu.Unlock()
}

type tuicHandler struct{ s *Server }

// tuicStreamConn reports the client's address as RemoteAddr so device
// limits and bans see the real client IP.
type tuicStreamConn struct {
	net.Conn
	remote net.Addr
}

func (c *tuicStreamConn) RemoteAddr() net.Addr { return c.remote }

func (h *tuicHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	user, ok := auth.UserFromContext[*stats.UserEntry](ctx)
	if !ok || user == nil || user.IsDisabled() {
		return
	}
	s := h.s
	sc := &tuicStreamConn{Conn: conn, remote: source.UDPAddr()}
	cid := s.trackConn(sc)
	if cid == 0 {
		return
	}
	defer s.untrackConn(cid)
	s.connectAndRelay(sc, user, destination.AddrString(), destination.Port, nil)
}

func (h *tuicHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
	user, ok := auth.UserFromContext[*stats.UserEntry](ctx)
	if !ok || user == nil || user.IsDisabled() || h.s.cfg.TUICDisableUDP {
		return
	}
	s := h.s
	clientIP := relay.ExtractClientIP(source.UDPAddr())
	connID, err := user.AcquireSession(clientIP, s.tracker.IPTTLSeconds(), s.tracker.RedisLimiter(), packetCloser{conn})
	if err != nil {
		return
	}
	defer user.ReleaseSession(connID)
	cid := s.trackConn(packetCloser{conn})
	if cid == 0 {
		return
	}
	defer s.untrackConn(cid)
	s.relayTUICUDP(conn, user)
}

type packetCloser struct{ c N.PacketConn }

func (p packetCloser) Close() error { return p.c.Close() }

// udpClientSide is the client half of a UDP association (TUIC, Mieru, ...).
type udpClientSide interface {
	// readPacket returns one datagram from the client and its target.
	readPacket(buf []byte) (n int, host string, port uint16, err error)
	// writePacket sends a reply datagram from src back to the client.
	writePacket(data []byte, src *net.UDPAddr) error
	SetReadDeadline(t time.Time) error
	Close() error
}

type tuicUDPSide struct{ c N.PacketConn }

func (t tuicUDPSide) readPacket(b []byte) (int, string, uint16, error) {
	in := buf.With(b)
	dest, err := t.c.ReadPacket(in)
	if err != nil {
		return 0, "", 0, err
	}
	return copy(b, in.Bytes()), dest.AddrString(), dest.Port, nil
}

func (t tuicUDPSide) writePacket(data []byte, src *net.UDPAddr) error {
	out := buf.NewSize(len(data))
	_, _ = out.Write(data)
	return t.c.WritePacket(out, M.SocksaddrFromNet(src).Unwrap())
}
func (t tuicUDPSide) SetReadDeadline(d time.Time) error { return t.c.SetReadDeadline(d) }
func (t tuicUDPSide) Close() error                      { return t.c.Close() }

func (s *Server) relayTUICUDP(conn N.PacketConn, user *stats.UserEntry) {
	s.relayUDPSession(tuicUDPSide{conn}, user)
}

// relayUDPSession relays one UDP association: packets from the client go out
// through route-selected sockets, replies come back to the client.
func (s *Server) relayUDPSession(conn udpClientSide, user *stats.UserEntry) {
	idleDur := s.udpIdleDur(10*time.Second, 60*time.Second)
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	var sockMu sync.Mutex
	sockets := make(map[string]net.PacketConn)
	closed := false
	var wg sync.WaitGroup

	startReader := func(key string, pc net.PacketConn) {
		wg.Add(1)
		go func() {
			defer func() {
				_ = pc.Close()
				sockMu.Lock()
				if sockets != nil && sockets[key] == pc {
					delete(sockets, key)
				}
				sockMu.Unlock()
				wg.Done()
			}()
			bp := bufpool.Get(bufpool.MaxUDPSize)
			b := *bp
			defer bufpool.Put(bp)
			nextWait := idleDur
			var fastTimeouts int
			for {
				if user.IsDisabled() {
					_ = conn.Close()
					return
				}
				_ = pc.SetReadDeadline(time.Now().Add(nextWait))
				readStart := time.Now()
				n, raddr, rerr := pc.ReadFrom(b)
				if rerr != nil {
					if isTimeout(rerr) || isNetTimeoutErr(rerr) {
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
				if !ok {
					continue
				}
				lastActive.Store(time.Now().UnixNano())
				if ul := user.EffectiveLimiter(); ul != nil {
					ul.Wait(n)
				}
				s.tracker.NodeLimiter.Wait(n)
				user.AddDownload(int64(n))
				if werr := conn.writePacket(b[:n], ua); werr != nil {
					return
				}
			}
		}()
	}

	getOrDial := func(ctx context.Context, route acl.OutboundTarget, isIPv6 bool) (net.PacketConn, error) {
		key := udpRouteKey(route, isIPv6)
		sockMu.Lock()
		if closed {
			sockMu.Unlock()
			return nil, net.ErrClosed
		}
		if pc, ok := sockets[key]; ok {
			sockMu.Unlock()
			return pc, nil
		}
		if len(sockets) >= 8 {
			sockMu.Unlock()
			return nil, errors.New("too many UDP route sockets")
		}
		sockMu.Unlock()
		newPC, err := relay.DialUDPForRoute(ctx, route, isIPv6, s.dnsRes)
		if err != nil {
			return nil, err
		}
		sockMu.Lock()
		defer sockMu.Unlock()
		if closed {
			_ = newPC.Close()
			return nil, net.ErrClosed
		}
		if existing, ok := sockets[key]; ok {
			_ = newPC.Close()
			return existing, nil
		}
		sockets[key] = newPC
		startReader(key, newPC)
		return newPC, nil
	}

	bp := bufpool.Get(bufpool.MaxUDPSize)
	in := *bp
	defer bufpool.Put(bp)
	nextWait := idleDur
	var fastTimeouts int
	for {
		if user.IsDisabled() {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(nextWait))
		readStart := time.Now()
		n, host, port, err := conn.readPacket(in)
		if err != nil {
			if isNetTimeoutErr(err) || isTimeout(err) {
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
		lastActive.Store(time.Now().UnixNano())
		aclEng := s.aclEng.Load()
		if aclEng.IsPortForbidden(port) {
			continue
		}
		route := aclEng.DecideForNode(s.cfg.NodeID, host, port, "", "")
		if route.Action == acl.ActionBlock {
			continue
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		dstAddr, rerr := relay.ResolveUDPTargetForRoute(rctx, host, port, route, s.dnsRes)
		if rerr != nil {
			rcancel()
			continue
		}
		pc, derr := getOrDial(rctx, route, dstAddr.IP.To4() == nil)
		rcancel()
		if derr != nil {
			continue
		}
		if ul := user.EffectiveLimiter(); ul != nil {
			ul.Wait(n)
		}
		s.tracker.NodeLimiter.Wait(n)
		user.AddUpload(int64(n))
		_, _ = pc.WriteTo(in[:n], dstAddr)
	}

	sockMu.Lock()
	closed = true
	for _, pc := range sockets {
		_ = pc.Close()
	}
	sockets = nil
	sockMu.Unlock()
	wg.Wait()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
