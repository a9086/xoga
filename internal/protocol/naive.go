package protocol

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/stats"
)

// NaiveProxy server: HTTP/2 (or HTTP/1.1) CONNECT over TLS with Basic
// proxy auth and the naive padding protocol (first 8 reads/writes in each
// direction carry a 3-byte header and random padding).

const naivePaddingCount = 8

func naivePaddingHeader() string {
	n := rand.IntN(32) + 30
	b := make([]byte, n)
	bits := rand.Uint64()
	for i := 0; i < 16; i++ {
		b[i] = "!#$()+<>?@[]^`{}"[bits&15]
		bits >>= 4
	}
	for i := 16; i < n; i++ {
		b[i] = '~'
	}
	return string(b)
}

type naivePadding struct {
	readPadding      int
	writePadding     int
	readRemaining    int
	paddingRemaining int
	hdr              [3]byte
}

func (p *naivePadding) read(r io.Reader, b []byte) (int, error) {
	if p.readRemaining > 0 {
		if len(b) > p.readRemaining {
			b = b[:p.readRemaining]
		}
		n, err := r.Read(b)
		p.readRemaining -= n
		return n, err
	}
	if p.paddingRemaining > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(p.paddingRemaining)); err != nil {
			return 0, err
		}
		p.paddingRemaining = 0
	}
	if p.readPadding < naivePaddingCount {
		if _, err := io.ReadFull(r, p.hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(p.hdr[:2]))
		p.paddingRemaining = int(p.hdr[2])
		p.readPadding++
		if size == 0 {
			return 0, nil
		}
		if len(b) > size {
			b = b[:size]
		}
		n, err := r.Read(b)
		p.readRemaining = size - n
		return n, err
	}
	return r.Read(b)
}

func (p *naivePadding) write(w io.Writer, data []byte) (int, error) {
	if p.writePadding >= naivePaddingCount {
		return w.Write(data)
	}
	total := 0
	for len(data) > 0 && p.writePadding < naivePaddingCount {
		chunk := data
		if len(chunk) > 65535 {
			chunk = chunk[:65535]
		}
		pad := rand.IntN(256)
		bp := bufpool.Get(3 + len(chunk) + pad)
		buf := (*bp)[:3+len(chunk)+pad]
		binary.BigEndian.PutUint16(buf, uint16(len(chunk)))
		buf[2] = byte(pad)
		copy(buf[3:], chunk)
		clear(buf[3+len(chunk):])
		_, err := w.Write(buf)
		bufpool.Put(bp)
		if err != nil {
			return total, err
		}
		p.writePadding++
		total += len(chunk)
		data = data[len(chunk):]
	}
	if len(data) > 0 {
		n, err := w.Write(data)
		return total + n, err
	}
	return total, nil
}

type addrOverrideConn struct {
	net.Conn
	remote net.Addr
}

func (c *addrOverrideConn) NetConn() net.Conn { return c.Conn }
func (c *addrOverrideConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// naiveConn is a padded tunnel over a raw (HTTP/1.1) connection.
type naiveConn struct {
	net.Conn
	remote net.Addr
	r      io.Reader
	p      naivePadding
}

func (c *naiveConn) NetConn() net.Conn { return c.Conn }
func (c *naiveConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *naiveConn) Read(b []byte) (int, error) {
	for {
		n, err := c.p.read(c.r, b)
		if n > 0 || err != nil || len(b) == 0 {
			return n, err
		}
	}
}
func (c *naiveConn) Write(b []byte) (int, error) { return c.p.write(c.Conn, b) }

// naiveH2Conn is a padded tunnel over one HTTP/2 CONNECT stream.
type naiveH2Conn struct {
	body   *resumableBodyReader
	w      http.ResponseWriter
	rc     *http.ResponseController
	outer  net.Conn
	remote net.Addr
	p      naivePadding
	wmu    sync.Mutex
	closed chan struct{}
	once   sync.Once
}

func (c *naiveH2Conn) Read(b []byte) (int, error) {
	for {
		n, err := c.p.read(c.body, b)
		if n > 0 || err != nil || len(b) == 0 {
			return n, err
		}
	}
}

func (c *naiveH2Conn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	n, err := c.p.write(c.w, b)
	if err == nil {
		err = c.rc.Flush()
	}
	return n, err
}

func (c *naiveH2Conn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		_ = c.body.Close()
	})
	return nil
}
func (c *naiveH2Conn) LocalAddr() net.Addr {
	if c.outer != nil {
		return c.outer.LocalAddr()
	}
	return &net.TCPAddr{}
}
func (c *naiveH2Conn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	if c.outer != nil {
		return c.outer.RemoteAddr()
	}
	return &net.TCPAddr{}
}
func (c *naiveH2Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *naiveH2Conn) SetReadDeadline(t time.Time) error  { return c.body.SetReadDeadline(t) }
func (c *naiveH2Conn) SetWriteDeadline(t time.Time) error { return c.rc.SetWriteDeadline(t) }

func (s *Server) naiveAuth(h string) *stats.UserEntry {
	const prefix = "basic "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return nil
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	idx := s.userIdx.Load()
	if u := idx.LookupPassword(pass); u != nil && !u.IsDisabled() {
		return u
	}
	if u := idx.LookupPassword(user); u != nil && !u.IsDisabled() && (pass == "" || pass == user) {
		return u
	}
	return nil
}

func splitConnectTarget(hostport string) (string, uint16, bool) {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(p)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return strings.Trim(host, "[]"), uint16(port), true
}

// serveNaive handles one TLS connection of a naive node.
func (s *Server) serveNaive(conn net.Conn) {
	if hc, ok := conn.(interface{ Handshake() error }); ok {
		if err := hc.Handshake(); err != nil {
			return
		}
	}
	proto := ""
	if tc, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		proto = tc.ConnectionState().NegotiatedProtocol
	}
	_ = conn.SetDeadline(time.Time{})
	if proto == "h2" {
		h2 := &http2.Server{IdleTimeout: s.connIdleDur(30*time.Second, 300*time.Second)}
		h2.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.naiveH2Request(conn, w, r)
		})})
		return
	}
	s.naiveH1(conn)
}

func (s *Server) naiveH2Request(outer net.Conn, w http.ResponseWriter, r *http.Request) {
	clientAddr := s.resolveHTTPClientAddr(outer, r)
	clientIP := relay.ExtractClientIP(clientAddr)
	if s.isBannedIP(clientIP) {
		s.naiveCamouflage(w)
		return
	}
	if r.Method != http.MethodConnect || r.Header.Get("Padding") == "" {
		s.naiveCamouflage(w)
		return
	}
	user := s.naiveAuth(r.Header.Get("Proxy-Authorization"))
	if user == nil {
		s.noteAuthFailureIP(clientIP)
		s.naiveCamouflage(w)
		return
	}
	host, port, ok := splitConnectTarget(r.Host)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Padding", naivePaddingHeader())
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}
	br := newResumableBodyReader(r.Body, 2, func() {
		_ = r.Body.Close()
	})
	c := &naiveH2Conn{
		body:   br,
		w:      w,
		rc:     rc,
		outer:  outer,
		remote: clientAddr,
		closed: make(chan struct{}),
	}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-r.Context().Done():
			_ = c.Close()
		case <-c.closed:
		}
	}()
	s.connectAndRelay(c, user, host, port, nil)
	_ = c.Close()
	<-watchDone
}

// naiveCamouflage answers non-proxy requests like a plain web server.
func (s *Server) naiveCamouflage(w http.ResponseWriter) {
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
}

func (s *Server) naiveH1(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var rec bytes.Buffer
	br := bufio.NewReaderSize(io.TeeReader(conn, &rec), 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	clientAddr := s.resolveHTTPClientAddr(conn, req)
	clientIP := relay.ExtractClientIP(clientAddr)
	wrapped := &addrOverrideConn{Conn: conn, remote: clientAddr}
	if s.isBannedIP(clientIP) {
		drainProbe(wrapped)
		return
	}
	if req.Method != http.MethodConnect || req.Header.Get("Padding") == "" {
		s.rejectWithFallback(wrapped, rec.Bytes(), conn)
		return
	}
	user := s.naiveAuth(req.Header.Get("Proxy-Authorization"))
	if user == nil {
		s.rejectWithFallback(wrapped, rec.Bytes(), conn)
		return
	}
	host, port, ok := splitConnectTarget(req.Host)
	if !ok {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nPadding: "+naivePaddingHeader()+"\r\n\r\n"); err != nil {
		return
	}
	// Bytes the bufio reader already pulled past the request belong to the tunnel.
	var r io.Reader = conn
	if n := br.Buffered(); n > 0 {
		pre, _ := br.Peek(n)
		r = io.MultiReader(bytes.NewReader(append([]byte(nil), pre...)), conn)
	}
	s.connectAndRelay(&naiveConn{Conn: conn, remote: clientAddr, r: r}, user, host, port, nil)
}
