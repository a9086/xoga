package protocol

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// gRPC transport ("gun", as in V2Ray/Xray/sing-box `grpc`): every HTTP/2 stream to
// /<serviceName>/Tun (or /TunMulti) carries one proxied connection. Each direction is a stream of
// gRPC messages wrapping protobuf `Hunk { bytes data = 1; }` (`MultiHunk { repeated bytes data = 1; }`).
// Works over TLS (ALPN h2) and over cleartext h2c, e.g. behind nginx grpc_pass.

const grpcMaxMessage = 4 << 20

func (s *Server) grpcPaths() (tun, multi string) {
	name := strings.TrimSpace(s.spec.GRPCServiceName)
	if s.cfg.GRPCServiceName != "" { // local override (heki *_grpc_service_name)
		name = s.cfg.GRPCServiceName
	}
	if strings.HasPrefix(name, "/") { // Xray custom full path form: "/a/b|c"
		return name, name
	}
	return "/" + name + "/Tun", "/" + name + "/TunMulti"
}

func (s *Server) serveGRPC(conn net.Conn) {
	// http2 checks the negotiated TLS version/ALPN up front, so finish the handshake first.
	if tc, ok := conn.(interface{ Handshake() error }); ok {
		if err := tc.Handshake(); err != nil {
			return
		}
	}
	_ = conn.SetDeadline(time.Time{})
	tun, multi := s.grpcPaths()
	h2 := &http2.Server{IdleTimeout: time.Duration(max(s.cfg.ConnIdleSec, 60)) * time.Second}
	h2.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || (r.URL.Path != tun && r.URL.Path != multi) ||
			!strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			w.Header().Set("Server", "nginx")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		br := newResumableBodyReader(r.Body, func() {
			_ = r.Body.Close()
		})
		gc := &grpcConn{
			body:   br,
			w:      w,
			rc:     rc,
			multi:  r.URL.Path == multi && multi != tun,
			local:  conn.LocalAddr(),
			remote: conn.RemoteAddr(),
			done:   make(chan struct{}),
		}
		s.dispatchStream(gc)
		_ = gc.Close()
	})})
}

type grpcConn struct {
	body   *resumableBodyReader
	w      http.ResponseWriter
	rc     *http.ResponseController
	multi  bool
	local  net.Addr
	remote net.Addr

	rmu     sync.Mutex
	pending []byte
	hdr     [5]byte
	msg     []byte

	wmu       sync.Mutex
	wbuf      []byte
	closeOnce sync.Once
	done      chan struct{}
}

func readUvarint(b []byte) (uint64, int) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0
	}
	return v, n
}

func (g *grpcConn) Read(p []byte) (int, error) {
	g.rmu.Lock()
	defer g.rmu.Unlock()
	for len(g.pending) == 0 {
		if _, err := io.ReadFull(g.body, g.hdr[:]); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(g.hdr[1:])
		if g.hdr[0] != 0 || n > grpcMaxMessage {
			return 0, errors.New("grpc: compressed or oversized message")
		}
		if cap(g.msg) < int(n) {
			g.msg = make([]byte, n)
		}
		g.msg = g.msg[:n]
		if _, err := io.ReadFull(g.body, g.msg); err != nil {
			return 0, err
		}
		// Decode Hunk / MultiHunk: every field-1 length-delimited entry is payload.
		b := g.msg
		for len(b) > 0 {
			tag, k := readUvarint(b)
			if k == 0 {
				return 0, errors.New("grpc: bad protobuf tag")
			}
			b = b[k:]
			switch tag & 7 {
			case 2:
				l, k := readUvarint(b)
				if k == 0 || uint64(len(b)-k) < l {
					return 0, errors.New("grpc: bad protobuf length")
				}
				if tag>>3 == 1 {
					g.pending = append(g.pending, b[k:k+int(l)]...)
				}
				b = b[k+int(l):]
			case 0:
				_, k := readUvarint(b)
				if k == 0 {
					return 0, errors.New("grpc: bad protobuf varint")
				}
				b = b[k:]
			default:
				return 0, errors.New("grpc: unsupported protobuf wire type")
			}
		}
	}
	n := copy(p, g.pending)
	g.pending = g.pending[n:]
	if len(g.pending) == 0 {
		g.pending = g.pending[:0:0]
	}
	return n, nil
}

func (g *grpcConn) Write(p []byte) (int, error) {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	select {
	case <-g.done:
		return 0, net.ErrClosed
	default:
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 32<<10 {
			chunk = chunk[:32<<10]
		}
		var vb [binary.MaxVarintLen64]byte
		vn := binary.PutUvarint(vb[:], uint64(len(chunk)))
		msgLen := 1 + vn + len(chunk)
		g.wbuf = g.wbuf[:0]
		g.wbuf = append(g.wbuf, 0, byte(msgLen>>24), byte(msgLen>>16), byte(msgLen>>8), byte(msgLen))
		g.wbuf = append(g.wbuf, 0x0a)
		g.wbuf = append(g.wbuf, vb[:vn]...)
		g.wbuf = append(g.wbuf, chunk...)
		if _, err := g.w.Write(g.wbuf); err != nil {
			return total, err
		}
		if err := g.rc.Flush(); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (g *grpcConn) Close() error {
	g.closeOnce.Do(func() {
		close(g.done)
		_ = g.body.Close()
	})
	return nil
}

func (g *grpcConn) LocalAddr() net.Addr  { return g.local }
func (g *grpcConn) RemoteAddr() net.Addr { return g.remote }
func (g *grpcConn) SetDeadline(t time.Time) error {
	_ = g.body.SetReadDeadline(t)
	return g.rc.SetWriteDeadline(t)
}
func (g *grpcConn) SetReadDeadline(t time.Time) error  { return g.body.SetReadDeadline(t) }
func (g *grpcConn) SetWriteDeadline(t time.Time) error { return g.rc.SetWriteDeadline(t) }
