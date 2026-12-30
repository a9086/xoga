package protocol

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/xmg665/xoga/internal/bufpool"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

type authNotifiable interface {
	noteAuthenticated()
}

func markStreamAuthenticated(c net.Conn) {
	cur := c
	for depth := 0; depth < 6 && cur != nil; depth++ {
		if an, ok := cur.(authNotifiable); ok {
			an.noteAuthenticated()
			return
		}
		w, ok := cur.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		cur = w.NetConn()
	}
}

// resumableBodyReader wraps an HTTP/1.1 or HTTP/2 request body with a genuine,
// resumable SetReadDeadline and zero idle heap/bufpool footprint:
//   - HTTP/2 (protoMajor >= 2): parks on a 0-byte r.src.Read(nil) inside http2.pipe
//     holding 0 B of buffer memory, borrowing a 4 KiB UploadSize slab only after data
//     is already buffered in the pipe and returning it immediately once consumed.
//   - HTTP/1.1 (protoMajor < 2): parks on a stack-local buffer (0 B of heap/bufpool),
//     and runs onClose inside closeOnce.Do so the HTTP/1.1 handler can wake a blocked
//     *http.body.Read via ResponseController.SetReadDeadline(now) before r.Body.Close()
//     without deadlocking on http.body.mu or racing handler teardown.
type resumableBodyReader struct {
	src        io.Reader
	protoMajor int
	onClose    func()

	startOnce sync.Once
	closeOnce sync.Once

	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	err      error
	closed   bool
	deadline time.Time
	timer    *time.Timer
	wakeCh   chan struct{}
}

func newResumableBodyReader(src io.Reader, protoMajor int, onClose func()) *resumableBodyReader {
	r := &resumableBodyReader{
		src:        src,
		protoMajor: protoMajor,
		onClose:    onClose,
		wakeCh:     make(chan struct{}, 1),
	}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *resumableBodyReader) pump() {
	if r.protoMajor >= 2 {
		r.pumpHTTP2()
		return
	}
	r.pumpStream()
}

func (r *resumableBodyReader) pumpHTTP2() {
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		// 0-byte Read on net/http and x/net/http2 requestBody blocks in pipe.Read
		// until pipe.b.Len() > 0 or stream error/EOF, holding 0 B of buffer while idle.
		_, err := r.src.Read(nil)
		if err != nil {
			r.mu.Lock()
			r.err = err
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}

		bp := bufpool.Get(bufpool.UploadSize)
		n, rerr := r.src.Read(*bp)
		if n == 0 && rerr == nil {
			// Defensive fallback if wrapped in a custom non-pipe reader whose 0-byte Read doesn't block.
			bufpool.Put(bp)
			r.pumpStream()
			return
		}

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			bufpool.Put(bp)
			return
		}
		if n > 0 {
			r.buf = (*bp)[:n]
		}
		if rerr != nil {
			r.err = rerr
		}
		r.cond.Broadcast()
		for len(r.buf) > 0 && !r.closed {
			r.mu.Unlock()
			<-r.wakeCh
			r.mu.Lock()
		}
		done := r.closed || r.err != nil
		r.mu.Unlock()

		// Release slab back to bufpool BEFORE parking on the next idle wait!
		bufpool.Put(bp)
		if done {
			return
		}
	}
}

func (r *resumableBodyReader) pumpStream() {
	var stackBuf [1024]byte
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		n, err := r.src.Read(stackBuf[:])

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		if n > 0 {
			r.buf = stackBuf[:n]
		}
		if err != nil {
			r.err = err
		}
		r.cond.Broadcast()
		for len(r.buf) > 0 && !r.closed {
			r.mu.Unlock()
			<-r.wakeCh
			r.mu.Lock()
		}
		done := r.closed || r.err != nil
		r.mu.Unlock()
		if done {
			return
		}
	}
}

func (r *resumableBodyReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, io.EOF
	}
	r.mu.Unlock()

	r.startOnce.Do(func() {
		go r.pump()
	})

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
	r.closeOnce.Do(func() {
		r.mu.Lock()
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
		if r.onClose != nil {
			r.onClose()
		}
	})
	return nil
}
