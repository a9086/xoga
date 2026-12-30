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

	"github.com/xmg665/xoga/internal/bufpool"
)

// XHTTP (Xray SplitHTTP) server transport. Supported modes, matching Xray's
// defaults (session id and seq in the path, padding in the Referer
// x_padding query): stream-one (one POST both ways), stream-up (POST up,
// GET down) and packet-up (numbered POSTs up, GET down). Works over REALITY,
// TLS h2, h2c and HTTP/1.1.

const (
	xhttpMaxEachPost     = 1_000_000
	xhttpMaxBufferedPost = 30
	xhttpSessionTTL      = 30 * time.Second
)

type xhttpState struct {
	once     sync.Once
	srv      *http.Server
	ln       *chanListener
	mu       sync.Mutex
	sessions map[string]*xhttpSession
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

type xhttpSession struct {
	id       string
	up       *xhttpUpload
	ready    chan struct{} // closed when the GET (download) arrived
	once     sync.Once
	getBound atomic.Bool
}

func (s *Server) xhttpSessionFor(id string) *xhttpSession {
	st := &s.xhttp
	st.mu.Lock()
	defer st.mu.Unlock()
	if sess, ok := st.sessions[id]; ok {
		return sess
	}
	sess := &xhttpSession{id: id, up: newXHTTPUpload(), ready: make(chan struct{})}
	st.sessions[id] = sess
	go func() {
		select {
		case <-time.After(xhttpSessionTTL):
			st.mu.Lock()
			if st.sessions[id] == sess {
				delete(st.sessions, id)
			}
			st.mu.Unlock()
			sess.up.Close()
		case <-sess.ready:
		}
	}()
	return sess
}

func (s *Server) dropXHTTPSession(sess *xhttpSession) {
	s.xhttp.mu.Lock()
	if s.xhttp.sessions[sess.id] == sess {
		delete(s.xhttp.sessions, sess.id)
	}
	s.xhttp.mu.Unlock()
	sess.up.Close()
}

var xhttpPaddingStr = strings.Repeat("X", 1000)

func (s *Server) xhttpNotFound(w http.ResponseWriter) {
	w.Header().Set("Server", "nginx")
	w.WriteHeader(http.StatusNotFound)
}

func (s *Server) serveXHTTP(w http.ResponseWriter, r *http.Request) {
	outer, _ := r.Context().Value(ctxKeyConn{}).(net.Conn)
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
	w.Header().Set("X-Padding", xhttpPaddingStr[:100+int(time.Now().UnixNano()%900)])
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

	trimmed := strings.Trim(rest, "/")
	sessionID, seq, _ := strings.Cut(trimmed, "/")
	if idx := strings.IndexByte(seq, '/'); idx >= 0 {
		seq = seq[:idx]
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
		s.xhttpDownload(w, r, outer, r.Body)
	case sessionID != "" && r.Method != http.MethodGet && seq == "":
		// stream-up: the POST body is the whole upload stream.
		if !allowed("stream-up") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sess := s.xhttpSessionFor(sessionID)
		done := make(chan struct{})
		bodyReader := newResumableBodyReader(r.Body, func() {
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
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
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
		var body []byte
		if r.ContentLength == 0 {
			body = nil
		} else if r.ContentLength > 0 {
			body = make([]byte, r.ContentLength)
			if _, err := io.ReadFull(r.Body, body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else {
			body, err = io.ReadAll(io.LimitReader(r.Body, xhttpMaxEachPost+1))
			if err != nil || len(body) > xhttpMaxEachPost {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		sess := s.xhttpSessionFor(sessionID)
		if err := sess.up.push(n, body); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if len(body) == 0 {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(http.StatusOK)
	case sessionID != "" && r.Method == http.MethodGet:
		sess := s.xhttpSessionFor(sessionID)
		if !sess.getBound.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		sess.once.Do(func() { close(sess.ready) })
		defer s.dropXHTTPSession(sess)
		s.xhttpDownload(w, r, outer, sess.up)
	default:
		s.xhttpNotFound(w)
	}
}

// xhttpDownload opens the response stream and runs the proxy protocol on it.
func (s *Server) xhttpDownload(w http.ResponseWriter, r *http.Request, outer net.Conn, up io.Reader) {
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}
	// Wrap raw http.Request.Body (stream-one) with resumableBodyReader so SetReadDeadline
	// (e.g. 150ms SNI peek or 120s idle checks during active downloads) never triggers
	// Go HTTP/2's one-shot non-resumable ResponseController.SetReadDeadline.
	if _, hasDL := up.(interface{ SetReadDeadline(time.Time) error }); !hasDL {
		closer, _ := up.(io.Closer)
		up = newResumableBodyReader(up, func() {
			if closer != nil {
				_ = closer.Close()
			}
		})
	}
	c := &xhttpConn{r: up, w: w, rc: rc, outer: outer, reqCtx: r.Context(), closed: make(chan struct{})}
	if outer == nil {
		c.remote = &net.TCPAddr{}
		if a, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err == nil {
			c.remote = a
		}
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
	wmu    sync.Mutex
	closed chan struct{}
	once   sync.Once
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
	if c.outer != nil {
		return c.outer.RemoteAddr()
	}
	return c.remote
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
// stream-up request body.
type xhttpUpload struct {
	mu       sync.Mutex
	cond     *sync.Cond
	next     uint64
	pending  map[uint64][]byte
	cur      []byte
	stream   io.Reader
	streamOK chan struct{}
	closed   bool
	deadline time.Time
	timer    *time.Timer
}

func newXHTTPUpload() *xhttpUpload {
	u := &xhttpUpload{pending: make(map[uint64][]byte)}
	u.cond = sync.NewCond(&u.mu)
	return u
}

var errXHTTPTooMany = errors.New("xhttp: too many buffered uploads")

func (u *xhttpUpload) push(seq uint64, b []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return net.ErrClosed
	}
	if seq < u.next {
		return nil // duplicate
	}
	if len(u.pending) >= xhttpMaxBufferedPost && seq != u.next {
		return errXHTTPTooMany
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
			u.mu.Unlock()
			return n, nil
		}
		if p, ok := u.pending[u.next]; ok {
			delete(u.pending, u.next)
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
	if !u.closed {
		u.closed = true
		if u.streamOK != nil {
			close(u.streamOK)
			u.streamOK = nil
		}
		if cl, ok := u.stream.(io.Closer); ok {
			streamCloser = cl
		}
		if u.timer != nil {
			u.timer.Stop()
		}
		u.cond.Broadcast()
	}
	u.mu.Unlock()
	if streamCloser != nil {
		_ = streamCloser.Close()
	}
	return nil
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// resumableBodyReader wraps an HTTP/2 request body (whose ResponseController.SetReadDeadline
// is one-shot and permanently latches os.ErrDeadlineExceeded on timeout) with a genuine,
// resumable SetReadDeadline so short SNI peeks and long unidirectional downloads never kill
// the stream or spin at 100% CPU.
type resumableBodyReader struct {
	src     io.Reader
	onClose func()

	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	err      error
	closed   bool
	deadline time.Time
	timer    *time.Timer
	wakeCh   chan struct{}
}

func newResumableBodyReader(src io.Reader, onClose func()) *resumableBodyReader {
	r := &resumableBodyReader{
		src:     src,
		onClose: onClose,
		wakeCh:  make(chan struct{}, 1),
	}
	r.cond = sync.NewCond(&r.mu)
	go r.pump()
	return r
}

func (r *resumableBodyReader) pump() {
	bp := bufpool.Get(bufpool.MediumSize)
	defer bufpool.Put(bp)
	raw := *bp

	for {
		r.mu.Lock()
		for len(r.buf) > 0 && !r.closed {
			r.mu.Unlock()
			<-r.wakeCh
			r.mu.Lock()
		}
		if r.closed {
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		n, err := r.src.Read(raw)

		r.mu.Lock()
		if !r.closed && n > 0 {
			r.buf = raw[:n]
		}
		if err != nil {
			r.err = err
		}
		r.cond.Broadcast()
		if err != nil || r.closed {
			for len(r.buf) > 0 && !r.closed {
				r.mu.Unlock()
				<-r.wakeCh
				r.mu.Lock()
			}
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
	}
}

func (r *resumableBodyReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	for {
		if r.closed {
			r.mu.Unlock()
			return 0, io.EOF
		}
		if len(r.buf) > 0 {
			n := copy(p, r.buf)
			r.buf = r.buf[n:]
			if len(r.buf) == 0 {
				select {
				case r.wakeCh <- struct{}{}:
				default:
				}
			}
			r.mu.Unlock()
			return n, nil
		}
		if r.err != nil {
			err := r.err
			r.mu.Unlock()
			return 0, err
		}
		if !r.deadline.IsZero() && !time.Now().Before(r.deadline) {
			r.mu.Unlock()
			return 0, timeoutErr{}
		}
		r.cond.Wait()
	}
}

func (r *resumableBodyReader) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deadline = t
	if t.IsZero() {
		if r.timer != nil {
			r.timer.Stop()
		}
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if r.timer != nil {
			r.timer.Stop()
		}
		r.cond.Broadcast()
		return nil
	}
	if r.timer == nil {
		r.timer = time.AfterFunc(d, func() {
			r.mu.Lock()
			r.cond.Broadcast()
			r.mu.Unlock()
		})
	} else {
		r.timer.Reset(d)
	}
	return nil
}

func (r *resumableBodyReader) Close() error {
	r.mu.Lock()
	wasClosed := r.closed
	r.closed = true
	r.buf = nil
	if r.timer != nil {
		r.timer.Stop()
	}
	r.cond.Broadcast()
	r.mu.Unlock()
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
	if !wasClosed && r.onClose != nil {
		r.onClose()
	}
	return nil
}
