package protocol

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmg665/xoga/internal/relay"
)

// XHTTP (Xray SplitHTTP) server transport. Supported modes, matching Xray's
// defaults (session id and seq in the path, padding in the Referer
// x_padding query): stream-one (one POST both ways), stream-up (POST up,
// GET down) and packet-up (numbered POSTs up, GET down). Works over REALITY,
// TLS h2, h2c and HTTP/1.1.

const (
	xhttpMaxEachPost         = 1_000_000
	xhttpMaxBufferedPost     = 30
	xhttpSessionTTL          = 30 * time.Second
	xhttpTombstoneTTLSec     = 30
	xhttpMaxSessionIDLen     = 128
	xhttpMaxSessions         = 1024
	xhttpMaxUnauthSessions   = 128
	xhttpMaxUnauthSeq        = 8
	xhttpMaxUnauthOutOfOrder = 256 << 10 // 256 KiB per-session out-of-order cap before auth
	xhttpMaxUnauthTotalBytes = 16 << 20  // 16 MiB node-wide cap across all unauthenticated packet-up buffers
	xhttpMaxClosedTombstones = 4096
)

type xhttpState struct {
	once        sync.Once
	srv         *http.Server
	ln          *chanListener
	mu          sync.Mutex
	sessions    map[string]*xhttpSession
	closed      map[string]int64 // closed sessionID -> expiry Unix sec (prevents late POSTs resurrecting dead sessions)
	unauthCount int
	unauthBytes atomic.Int64
}

type ctxKeyConn struct{}

// chanListener feeds accepted connections into a shared http.Server.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

// doneConn reports when net/http is finished with a connection. Wrapping
// already-encrypted *tls.Conn / *reality.Conn in doneConn lets net/http's
// native UnencryptedHTTP2 + HTTP1 handler serve both HTTP/2 (including
// REALITY + XHTTP H2 and TLS ALPN h2) and HTTP/1.1 while preserving ConnContext.
type doneConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *doneConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (s *Server) xhttpPath() string {
	p := strings.TrimSpace(s.spec.WSPath)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func (s *Server) xhttpInit() {
	s.xhttp.once.Do(func() {
		s.xhttp.sessions = make(map[string]*xhttpSession)
		s.xhttp.closed = make(map[string]int64)
		s.xhttp.ln = &chanListener{ch: make(chan net.Conn), done: make(chan struct{}), addr: &net.TCPAddr{}}
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		protocols.SetUnencryptedHTTP2(true)
		srv := &http.Server{
			Handler:           http.HandlerFunc(s.serveXHTTP),
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       s.connIdleDur(30*time.Second, 300*time.Second),
			ErrorLog:          log.New(io.Discard, "", 0),
			Protocols:         protocols,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				return context.WithValue(ctx, ctxKeyConn{}, c)
			},
		}
		s.xhttp.srv = srv
		go func() { _ = srv.Serve(s.xhttp.ln) }()
	})
}

func (s *Server) closeXHTTP() {
	if s.xhttp.srv != nil {
		_ = s.xhttp.ln.Close()
		_ = s.xhttp.srv.Close()
	}
}

// serveXHTTPConn hands one accepted connection to the shared HTTP server and
// waits until it is done with it.
func (s *Server) serveXHTTPConn(conn net.Conn) {
	s.xhttpInit()
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	c := &doneConn{Conn: conn, done: done}
	select {
	case s.xhttp.ln.ch <- c:
	case <-s.xhttp.ln.done:
		return
	}
	<-done
}

func validXHTTPSessionID(id string) bool {
	if id == "" || len(id) > xhttpMaxSessionIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

type xhttpSession struct {
	id         string
	st         *xhttpState
	up         *xhttpUpload
	ready      chan struct{} // closed when the GET (download) arrived
	once       sync.Once
	getBound   atomic.Bool
	authed     atomic.Bool
	countedUna bool // guarded by st.mu: whether counted in st.unauthCount
}

func (sess *xhttpSession) markAuthenticated() {
	if !sess.authed.CompareAndSwap(false, true) {
		return
	}
	sess.up.markAuthenticated()
	st := sess.st
	if st != nil {
		st.mu.Lock()
		if sess.countedUna {
			sess.countedUna = false
			if st.unauthCount > 0 {
				st.unauthCount--
			}
		}
		st.mu.Unlock()
	}
}

func (st *xhttpState) sweepClosedLocked(now int64) {
	if len(st.closed) < 256 {
		return
	}
	for k, exp := range st.closed {
		if exp <= now {
			delete(st.closed, k)
		}
	}
	if len(st.closed) >= xhttpMaxClosedTombstones {
		// Under heavy churn, drop expired or arbitrary half to stay strictly bounded.
		n := 0
		for k := range st.closed {
			delete(st.closed, k)
			n++
			if n >= xhttpMaxClosedTombstones/2 {
				break
			}
		}
	}
}

func (s *Server) isXHTTPSessionClosed(id string) bool {
	st := &s.xhttp
	now := time.Now().Unix()
	st.mu.Lock()
	exp, ok := st.closed[id]
	if ok && exp <= now {
		delete(st.closed, id)
		ok = false
	}
	st.mu.Unlock()
	return ok
}

var (
	errXHTTPSessionClosed = errors.New("xhttp: session already closed")
	errXHTTPSessionBusy   = errors.New("xhttp: too many pending sessions")
)

func (s *Server) xhttpSessionFor(id string) (*xhttpSession, error) {
	st := &s.xhttp
	now := time.Now().Unix()
	st.mu.Lock()
	if exp, dead := st.closed[id]; dead {
		if exp > now {
			st.mu.Unlock()
			return nil, errXHTTPSessionClosed
		}
		delete(st.closed, id)
	}
	if sess, ok := st.sessions[id]; ok {
		st.mu.Unlock()
		return sess, nil
	}
	if len(st.sessions) >= xhttpMaxSessions || st.unauthCount >= xhttpMaxUnauthSessions {
		st.mu.Unlock()
		return nil, errXHTTPSessionBusy
	}
	sess := &xhttpSession{
		id:         id,
		st:         st,
		up:         newXHTTPUpload(&st.unauthBytes),
		ready:      make(chan struct{}),
		countedUna: true,
	}
	st.sessions[id] = sess
	st.unauthCount++
	st.mu.Unlock()

	go func() {
		select {
		case <-time.After(xhttpSessionTTL):
			s.dropXHTTPSession(sess)
		case <-sess.ready:
		}
	}()
	return sess, nil
}

func (s *Server) dropXHTTPSession(sess *xhttpSession) {
	st := &s.xhttp
	now := time.Now().Unix()
	st.mu.Lock()
	if st.sessions[sess.id] == sess {
		delete(st.sessions, sess.id)
		if sess.countedUna {
			sess.countedUna = false
			if st.unauthCount > 0 {
				st.unauthCount--
			}
		}
		st.sweepClosedLocked(now)
		st.closed[sess.id] = now + xhttpTombstoneTTLSec
	}
	st.mu.Unlock()
	sess.up.Close()
}

var xhttpPaddingStr = strings.Repeat("X", 1000)

func (s *Server) xhttpNotFound(w http.ResponseWriter) {
	w.Header().Set("Server", "nginx")
	w.WriteHeader(http.StatusNotFound)
}

func (s *Server) serveXHTTP(w http.ResponseWriter, r *http.Request) {
	outer, _ := r.Context().Value(ctxKeyConn{}).(net.Conn)
	clientAddr := s.resolveHTTPClientAddr(outer, r)
	if s.isBannedIP(relay.ExtractClientIP(clientAddr)) {
		s.xhttpNotFound(w)
		return
	}

	path := s.xhttpPath()
	bare := strings.TrimSuffix(path, "/")
	var rest string
	switch {
	case strings.HasPrefix(r.URL.Path, path):
		rest = r.URL.Path[len(path):]
	case bare != "" && r.URL.Path == bare:
		// stream-one clients may request the exact path without trailing slash (e.g. POST /xhttp).
		rest = ""
	default:
		s.xhttpNotFound(w)
		return
	}
	if s.cfg.WSCheckHost && s.spec.WSHost != "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		okHost := false
		for _, want := range strings.Split(s.spec.WSHost, ",") {
			if strings.EqualFold(strings.TrimSpace(want), host) {
				okHost = true
			}
		}
		if !okHost {
			s.xhttpNotFound(w)
			return
		}
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	} else {
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST")

	trimmed := strings.Trim(rest, "/")
	sessionID, seq, _ := strings.Cut(trimmed, "/")
	if idx := strings.IndexByte(seq, '/'); idx >= 0 {
		seq = seq[:idx]
	}

	// Attach disguise X-Padding on GET, stream-one, stream-up, OPTIONS, and initial seq=="0",
	// omitting 100-1000B header padding on empty packet-up data acknowledgments (seq > 0)
	// so high-frequency small packets never suffer 5x-10x header bandwidth amplification.
	if seq == "" || seq == "0" || r.Method == http.MethodGet || r.Method == http.MethodOptions {
		w.Header().Set("X-Padding", xhttpPaddingStr[:100+int(time.Now().UnixNano()%900)])
	}

	if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
		w.Header().Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
		if reqHeaders := r.Header.Get("Access-Control-Request-Headers"); reqHeaders != "" {
			w.Header().Set("Access-Control-Allow-Headers", reqHeaders)
		} else {
			w.Header().Set("Access-Control-Allow-Headers", "*")
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	if sessionID != "" && !validXHTTPSessionID(sessionID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	mode := s.spec.XHTTPMode
	allowed := func(m string) bool {
		if mode == "" || mode == "auto" || mode == m {
			return true
		}
		// Match Xray-core splithttp/hub.go: server mode "stream-up" also accepts "stream-one".
		return mode == "stream-up" && m == "stream-one"
	}

	switch {
	case sessionID == "" && r.Method != http.MethodGet:
		// stream-one: one POST carries both directions.
		if !allowed("stream-one") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.xhttpDownload(w, r, outer, clientAddr, r.Body, nil)
	case sessionID != "" && r.Method != http.MethodGet && seq == "":
		// stream-up: the POST body is the whole upload stream.
		if !allowed("stream-up") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sess, serr := s.xhttpSessionFor(sessionID)
		if serr != nil {
			if errors.Is(serr, errXHTTPSessionBusy) {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		postRC := http.NewResponseController(w)
		_ = postRC.EnableFullDuplex()
		isH1 := r.ProtoMajor == 1
		done := make(chan struct{})
		bodyReader := newResumableBodyReader(r.Body, r.ProtoMajor, func() {
			if isH1 {
				_ = postRC.SetReadDeadline(time.Now())
			}
			_ = r.Body.Close()
		})
		if err := sess.up.setStream(bodyReader, done); err != nil {
			_ = bodyReader.Close()
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = postRC.Flush()
		select {
		case <-r.Context().Done():
		case <-done:
		}
		_ = bodyReader.Close()
	case sessionID != "" && seq != "":
		// packet-up: one numbered chunk per request.
		if !allowed("packet-up") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		n, err := strconv.ParseUint(seq, 10, 64)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.ContentLength > xhttpMaxEachPost {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		// Reject late in-flight POSTs for already-closed sessions and out-of-range
		// unauthenticated sequence numbers BEFORE reading or allocating the 1 MB body!
		if s.isXHTTPSessionClosed(sessionID) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sess, serr := s.xhttpSessionFor(sessionID)
		if serr != nil {
			if errors.Is(serr, errXHTTPSessionBusy) {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if !sess.up.canAcceptSeq(n) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body []byte
		if r.ContentLength == 0 {
			body = nil
		} else if r.ContentLength > 0 {
			if !sess.up.canAcceptSize(n, int(r.ContentLength)) {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			body = make([]byte, r.ContentLength)
			if _, err := io.ReadFull(r.Body, body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else {
			maxRead := sess.up.maxChunkRead(n)
			if maxRead <= 0 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			body, err = io.ReadAll(io.LimitReader(r.Body, int64(maxRead)+1))
			if err != nil || len(body) > maxRead {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if err := sess.up.push(n, body); err != nil {
			if errors.Is(err, errXHTTPUnauthQuota) {
				w.WriteHeader(http.StatusTooManyRequests)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if len(body) == 0 {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(http.StatusOK)
	case sessionID != "" && r.Method == http.MethodGet:
		sess, serr := s.xhttpSessionFor(sessionID)
		if serr != nil {
			if errors.Is(serr, errXHTTPSessionBusy) {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if !sess.getBound.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		sess.once.Do(func() { close(sess.ready) })
		defer s.dropXHTTPSession(sess)
		s.xhttpDownload(w, r, outer, clientAddr, sess.up, sess.markAuthenticated)
	default:
		s.xhttpNotFound(w)
	}
}

// xhttpDownload opens the response stream and runs the proxy protocol on it.
func (s *Server) xhttpDownload(w http.ResponseWriter, r *http.Request, outer net.Conn, clientAddr net.Addr, up io.Reader, onAuth func()) {
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}
	// Wrap raw http.Request.Body (stream-one) with resumableBodyReader so SetReadDeadline
	// never triggers Go HTTP/2's one-shot non-resumable deadline, while waking HTTP/1.1's
	// mutex-holding *http.body.Read via rc.SetReadDeadline(now) before r.Body.Close().
	if _, hasDL := up.(interface{ SetReadDeadline(time.Time) error }); !hasDL {
		closer, _ := up.(io.Closer)
		isH1 := r.ProtoMajor == 1
		up = newResumableBodyReader(up, r.ProtoMajor, func() {
			if isH1 {
				_ = rc.SetReadDeadline(time.Now())
			}
			if closer != nil {
				_ = closer.Close()
			}
		})
	}
	c := &xhttpConn{
		r:      up,
		w:      w,
		rc:     rc,
		outer:  outer,
		remote: clientAddr,
		reqCtx: r.Context(),
		onAuth: onAuth,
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
	s.dispatchStream(c)
	_ = c.Close()
	<-watchDone
}

type xhttpConn struct {
	r      io.Reader
	w      http.ResponseWriter
	rc     *http.ResponseController
	outer  net.Conn
	remote net.Addr
	reqCtx context.Context
	onAuth func()
	wmu    sync.Mutex
	closed chan struct{}
	once   sync.Once
}

func (c *xhttpConn) noteAuthenticated() {
	if c.onAuth != nil {
		c.onAuth()
	}
}

func (c *xhttpConn) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if err != nil && n == 0 {
		select {
		case <-c.closed:
			return 0, io.EOF
		default:
		}
	}
	return n, err
}

func (c *xhttpConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	n, err := c.w.Write(b)
	if err == nil {
		err = c.rc.Flush()
	}
	return n, err
}

func (c *xhttpConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		if cl, ok := c.r.(io.Closer); ok {
			_ = cl.Close()
		}
	})
	return nil
}

func (c *xhttpConn) LocalAddr() net.Addr {
	if c.outer != nil {
		return c.outer.LocalAddr()
	}
	return &net.TCPAddr{}
}
func (c *xhttpConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	if c.outer != nil {
		return c.outer.RemoteAddr()
	}
	return &net.TCPAddr{}
}
func (c *xhttpConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *xhttpConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}
func (c *xhttpConn) SetWriteDeadline(t time.Time) error { return c.rc.SetWriteDeadline(t) }

// xhttpUpload reassembles packet-up chunks in seq order, or streams a
// stream-up request body, while bounding unauthenticated pending memory.
type xhttpUpload struct {
	mu         sync.Mutex
	cond       *sync.Cond
	next       uint64
	pending    map[uint64][]byte
	cur        []byte
	authed     bool
	unauthAcct *atomic.Int64
	unauthHeld int64
	oooBytes   int
	stream     io.Reader
	streamOK   chan struct{}
	closed     bool
	deadline   time.Time
	timer      *time.Timer
}

func newXHTTPUpload(unauthAcct *atomic.Int64) *xhttpUpload {
	u := &xhttpUpload{
		pending:    make(map[uint64][]byte),
		unauthAcct: unauthAcct,
	}
	u.cond = sync.NewCond(&u.mu)
	return u
}

var (
	errXHTTPTooMany     = errors.New("xhttp: too many buffered uploads")
	errXHTTPUnauthQuota = errors.New("xhttp: unauthenticated buffer limit exceeded")
)

func (u *xhttpUpload) releaseUnauthLocked(delta int64) {
	if delta <= 0 || u.unauthHeld <= 0 {
		return
	}
	if delta > u.unauthHeld {
		delta = u.unauthHeld
	}
	u.unauthHeld -= delta
	if u.unauthAcct != nil {
		u.unauthAcct.Add(-delta)
	}
}

func (u *xhttpUpload) markAuthenticated() {
	u.mu.Lock()
	if !u.authed {
		u.authed = true
		u.releaseUnauthLocked(u.unauthHeld)
	}
	u.mu.Unlock()
}

func (u *xhttpUpload) canAcceptSeq(seq uint64) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	if seq < u.next {
		return true
	}
	if !u.authed && seq-u.next >= xhttpMaxUnauthSeq {
		return false
	}
	if seq-u.next >= xhttpMaxBufferedPost*2 || (len(u.pending) >= xhttpMaxBufferedPost && seq != u.next) {
		return false
	}
	return true
}

func (u *xhttpUpload) maxChunkRead(seq uint64) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return 0
	}
	if !u.authed {
		if seq-u.next >= xhttpMaxUnauthSeq {
			return 0
		}
		limit := xhttpMaxEachPost
		if seq != u.next {
			rem := xhttpMaxUnauthOutOfOrder - u.oooBytes
			if rem <= 0 {
				return 0
			}
			if rem < limit {
				limit = rem
			}
		}
		if u.unauthAcct != nil {
			remGlobal := int(xhttpMaxUnauthTotalBytes - u.unauthAcct.Load())
			if remGlobal <= 0 {
				return 0
			}
			if remGlobal < limit {
				limit = remGlobal
			}
		}
		return limit
	}
	return xhttpMaxEachPost
}

func (u *xhttpUpload) canAcceptSize(seq uint64, sz int) bool {
	if sz < 0 || sz > xhttpMaxEachPost {
		return false
	}
	return sz <= u.maxChunkRead(seq)
}

func (u *xhttpUpload) push(seq uint64, b []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	if seq < u.next {
		return nil // duplicate
	}
	if _, dup := u.pending[seq]; dup {
		return nil
	}
	if len(u.pending) >= xhttpMaxBufferedPost && seq != u.next {
		return errXHTTPTooMany
	}
	if !u.authed {
		if seq-u.next >= xhttpMaxUnauthSeq {
			return errXHTTPTooMany
		}
		if seq != u.next && u.oooBytes+len(b) > xhttpMaxUnauthOutOfOrder {
			return errXHTTPUnauthQuota
		}
		if len(b) > 0 && u.unauthAcct != nil {
			if u.unauthAcct.Add(int64(len(b))) > xhttpMaxUnauthTotalBytes {
				u.unauthAcct.Add(-int64(len(b)))
				return errXHTTPUnauthQuota
			}
			u.unauthHeld += int64(len(b))
		}
		if seq != u.next {
			u.oooBytes += len(b)
		}
	}
	u.pending[seq] = b
	u.cond.Broadcast()
	return nil
}

func (u *xhttpUpload) setStream(r io.Reader, done chan struct{}) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed || u.stream != nil {
		close(done)
		return errors.New("xhttp: upload stream already set")
	}
	u.stream = r
	u.streamOK = done
	if !u.deadline.IsZero() {
		if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = d.SetReadDeadline(u.deadline)
		}
	}
	u.cond.Broadcast()
	return nil
}

func (u *xhttpUpload) Read(b []byte) (int, error) {
	u.mu.Lock()
	for {
		if len(u.cur) > 0 {
			n := copy(b, u.cur)
			u.cur = u.cur[n:]
			if !u.authed {
				u.releaseUnauthLocked(int64(n))
			}
			u.mu.Unlock()
			return n, nil
		}
		if p, ok := u.pending[u.next]; ok {
			delete(u.pending, u.next)
			if !u.authed && u.oooBytes >= len(p) {
				u.oooBytes -= len(p)
			} else if !u.authed {
				u.oooBytes = 0
			}
			u.next++
			u.cur = p
			continue
		}
		if u.stream != nil {
			r := u.stream
			u.mu.Unlock()
			n, err := r.Read(b)
			if err != nil {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					u.mu.Lock()
					if u.streamOK != nil {
						close(u.streamOK)
						u.streamOK = nil
					}
					u.mu.Unlock()
				}
			}
			return n, err
		}
		if u.closed {
			u.mu.Unlock()
			return 0, io.EOF
		}
		if !u.deadline.IsZero() && !time.Now().Before(u.deadline) {
			u.mu.Unlock()
			return 0, timeoutErr{}
		}
		u.cond.Wait()
	}
}

func (u *xhttpUpload) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	u.deadline = t
	stream := u.stream
	if t.IsZero() {
		if u.timer != nil {
			u.timer.Stop()
		}
		u.mu.Unlock()
		if d, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			return d.SetReadDeadline(t)
		}
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if u.timer != nil {
			u.timer.Stop()
		}
		u.cond.Broadcast()
		u.mu.Unlock()
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			return dl.SetReadDeadline(t)
		}
		return nil
	}
	if stream == nil {
		if u.timer == nil {
			u.timer = time.AfterFunc(d, func() {
				u.mu.Lock()
				u.cond.Broadcast()
				u.mu.Unlock()
			})
		} else {
			u.timer.Reset(d)
		}
	}
	u.mu.Unlock()
	if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		return dl.SetReadDeadline(t)
	}
	return nil
}

func (u *xhttpUpload) Close() error {
	u.mu.Lock()
	var streamCloser io.Closer
	var doneCh chan struct{}
	if !u.closed {
		u.closed = true
		u.pending = nil
		u.cur = nil
		u.oooBytes = 0
		u.releaseUnauthLocked(u.unauthHeld)
		doneCh = u.streamOK
		u.streamOK = nil
		if cl, ok := u.stream.(io.Closer); ok {
			streamCloser = cl
		}
		if u.timer != nil {
			u.timer.Stop()
		}
		u.cond.Broadcast()
	}
	u.mu.Unlock()
	// Close bodyReader BEFORE signaling streamOK so HTTP/1.1 POST handler stays
	// inside ServeHTTP while postRC.SetReadDeadline(now) wakes *http.body.Read!
	if streamCloser != nil {
		_ = streamCloser.Close()
	}
	if doneCh != nil {
		close(doneCh)
	}
	return nil
}
