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

	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
)

// gRPC (V2Ray/Xray gun) transport over HTTP/2. Each bidirectional stream on
// /{ServiceName}/Tun (or /TunMulti) carries length-prefixed protobuf Hunk
// messages (field 1, wire type 2: raw bytes) and maps to one proxy connection.

const grpcMaxMessage = 4 << 20

func (s *Server) grpcPaths() (tun, multi string) {
	svc := strings.Trim(strings.TrimSpace(s.spec.GRPCServiceName), "/")
	if svc == "" {
		return "/Tun", "/TunMulti"
	}
	return "/" + svc + "/Tun", "/" + svc + "/TunMulti"
}

func (s *Server) serveGRPC(conn net.Conn) {
	if hc, ok := conn.(interface{ Handshake() error }); ok {
		if err := hc.Handshake(); err != nil {
			return
		}
	}
	_ = conn.SetDeadline(time.Time{})
	tun, multi := s.grpcPaths()
	h2 := &http2.Server{IdleTimeout: s.connIdleDur(30*time.Second, 300*time.Second)}
	h2.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientAddr := s.resolveHTTPClientAddr(conn, r)
		if s.isBannedIP(relay.ExtractClientIP(clientAddr)) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || (r.URL.Path != tun && r.URL.Path != multi) {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "12") // UNIMPLEMENTED
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		br := newResumableBodyReader(r.Body, 2, func() {
			_ = r.Body.Close()
		})
		gc := &grpcConn{
			body:   br,
			w:      w,
			rc:     rc,
			multi:  r.URL.Path == multi && multi != tun,
			local:  conn.LocalAddr(),
			remote: clientAddr,
			done:   make(chan struct{}),
		}
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			select {
			case <-r.Context().Done():
				_ = gc.Close()
			case <-gc.done:
			}
		}()
		s.dispatchStream(gc)
		_ = gc.Close()
		<-watchDone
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
		if n == 0 {
			continue
		}

		var msg []byte
		var bp *[]byte
		if int(n) <= bufpool.MaxFrameSize {
			bp = bufpool.Get(int(n))
			msg = (*bp)[:n]
		} else {
			msg = make([]byte, n)
		}
		if _, err := io.ReadFull(g.body, msg); err != nil {
			if bp != nil {
				bufpool.Put(bp)
			}
			return 0, err
		}

		// Decode Hunk / MultiHunk: every field-1 length-delimited entry is payload.
		b := msg
		for len(b) > 0 {
			tag, k := readUvarint(b)
			if k == 0 {
				if bp != nil {
					bufpool.Put(bp)
				}
				return 0, errors.New("grpc: bad protobuf tag")
			}
			b = b[k:]
			switch tag & 7 {
			case 2:
				l, k := readUvarint(b)
				if k == 0 || uint64(len(b)-k) < l {
					if bp != nil {
						bufpool.Put(bp)
					}
					return 0, errors.New("grpc: bad protobuf length")
				}
				if tag>>3 == 1 {
					g.pending = append(g.pending, b[k:k+int(l)]...)
				}
				b = b[k+int(l):]
			case 0:
				_, k := readUvarint(b)
				if k == 0 {
					if bp != nil {
						bufpool.Put(bp)
					}
					return 0, errors.New("grpc: bad protobuf varint")
				}
				b = b[k:]
			default:
				if bp != nil {
					bufpool.Put(bp)
				}
				return 0, errors.New("grpc: unsupported protobuf wire type")
			}
		}
		if bp != nil {
			bufpool.Put(bp)
		}
	}
	n := copy(p, g.pending)
	if n < len(g.pending) {
		copied := copy(g.pending, g.pending[n:])
		g.pending = g.pending[:copied]
	} else if cap(g.pending) > 64<<10 {
		// Release oversized slice after a >64 KiB burst so idle streams hold minimal heap.
		g.pending = nil
	} else {
		// Preserve capacity <= 64 KiB so normal gRPC packets reuse g.pending with 0 allocs.
		g.pending = g.pending[:0]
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
