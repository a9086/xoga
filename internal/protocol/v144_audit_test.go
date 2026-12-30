package protocol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// TestXHTTPHTTP1StreamOneAndStreamUpDisableAndKickNoDeadlock verifies that closing or
// kicking an active HTTP/1.1 XHTTP stream while *http.body.Read is parked waiting for the
// next client chunk wakes Read via ResponseController.SetReadDeadline(now) instead of
// deadlocking on Go stdlib's internal http.body.mu mutex.
func TestXHTTPHTTP1StreamOneAndStreamUpDisableAndKickNoDeadlock(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	hdr := trojanRequest("xh-h1-kick", echoHost, echoPort)

	for _, mode := range []string{"stream-one", "stream-up"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			cfg.ForceCloseSSL = true
			tr := stats.NewTracker(cfg)
			users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 7, UUIDOrPass: "xh-h1-kick", RemainBytes: -1}})
			user := users[0]

			port := freeTCPPort(t)
			spec := &panel.NodeSpec{
				Protocol:   "trojan",
				Network:    "xhttp",
				WSPath:     "/xh",
				XHTTPMode:  mode,
				ListenIP:   "127.0.0.1",
				ServerPort: port,
			}
			srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			cli, base := xhttpClient(port, false, false) // plain HTTP/1.1
			pr, pw := io.Pipe()
			defer pw.Close()

			var resp *http.Response
			switch mode {
			case "stream-one":
				respCh := make(chan *http.Response, 1)
				errCh := make(chan error, 1)
				go func() {
					r, derr := cli.Do(xhttpReq(http.MethodPost, base+"/xh/", pr))
					if derr != nil {
						errCh <- derr
						return
					}
					respCh <- r
				}()
				first := []byte("hello-h1-stream-one")
				if _, err := pw.Write(append(append([]byte(nil), hdr...), first...)); err != nil {
					t.Fatal(err)
				}
				select {
				case derr := <-errCh:
					t.Fatalf("HTTP/1.1 stream-one POST failed: %v", derr)
				case resp = <-respCh:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for HTTP/1.1 stream-one response headers")
				}
				defer resp.Body.Close()
				got := make([]byte, len(first))
				if _, err := io.ReadFull(resp.Body, got); err != nil || !bytes.Equal(got, first) {
					t.Fatalf("echo mismatch: got %q err=%v", got, err)
				}
			case "stream-up":
				sid := "h1-stream-up-kick-sid"
				var gerr error
				resp, gerr = cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if gerr != nil {
					t.Fatalf("HTTP/1.1 stream-up GET failed: %v", gerr)
				}
				defer resp.Body.Close()
				go func() {
					r2, perr := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid, pr))
					if perr == nil {
						r2.Body.Close()
					}
				}()
				first := []byte("hello-h1-stream-up")
				if _, err := pw.Write(append(append([]byte(nil), hdr...), first...)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(first))
				if _, err := io.ReadFull(resp.Body, got); err != nil || !bytes.Equal(got, first) {
					t.Fatalf("echo mismatch: got %q err=%v", got, err)
				}
			}

			// Give pumpStream a moment to re-enter r.Body.Read(stackBuf[:]) while pw is idle.
			time.Sleep(40 * time.Millisecond)

			kickDone := make(chan int, 1)
			go func() {
				kickDone <- user.DisableAndKick()
			}()
			select {
			case kicked := <-kickDone:
				if kicked < 1 {
					t.Fatalf("expected at least 1 kicked session, got %d", kicked)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("DisableAndKick deadlocked on HTTP/1.1 request body mutex!")
			}
		})
	}
}

func TestXHTTPUnauthSessionCapTombstoneAndPacketUpNoPaddingAmplification(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()

	cfg := config.Default()
	cfg.ForceCloseSSL = true
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "xh-oom-pass", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{
		Protocol:   "trojan",
		Network:    "xhttp",
		WSPath:     "/xh",
		XHTTPMode:  "packet-up",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
	}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, base := xhttpClient(port, false, true)

	// 1. Overlong / invalid sessionID and unauthenticated high seq (>= xhttpMaxUnauthSeq) must be rejected.
	rLong, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+strings.Repeat("a", 200)+"/0", bytes.NewReader([]byte("x"))))
	if err != nil {
		t.Fatal(err)
	}
	rLong.Body.Close()
	if rLong.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for overlong sessionID, got %d", rLong.StatusCode)
	}

	rHighSeq, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/unauth-high-seq/20", bytes.NewReader([]byte("unauth-payload"))))
	if err != nil {
		t.Fatal(err)
	}
	rHighSeq.Body.Close()
	if rHighSeq.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unauthenticated seq >= %d, got %d", xhttpMaxUnauthSeq, rHighSeq.StatusCode)
	}

	// 2. Authenticate a legitimate packet-up session: verify seq=0 has X-Padding, seq>0 omits X-Padding,
	// and late POST after GET closes is rejected by tombstone instead of resurrecting an orphan session.
	hdr := trojanRequest("xh-oom-pass", echoHost, echoPort)
	validSID := "legit-session-tombstone-check"
	r0, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+validSID+"/0", bytes.NewReader(hdr)))
	if err != nil {
		t.Fatal(err)
	}
	r0.Body.Close()
	if r0.StatusCode != http.StatusOK || r0.Header.Get("X-Padding") == "" {
		t.Fatalf("expected 200 with X-Padding on seq=0, got status=%d pad=%q", r0.StatusCode, r0.Header.Get("X-Padding"))
	}

	getResp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+validSID, nil))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("ping-no-padding-amp")
	r1, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+validSID+"/1", bytes.NewReader(msg)))
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("seq=1 status=%d", r1.StatusCode)
	}
	if pad := r1.Header.Get("X-Padding"); pad != "" {
		t.Fatalf("expected empty X-Padding on packet-up data ack (seq>0), got %d bytes", len(pad))
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(getResp.Body, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q %v", got, err)
	}
	_ = getResp.Body.Close()

	// Wait briefly for server GET handler teardown to invoke dropXHTTPSession.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.isXHTTPSessionClosed(validSID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.isXHTTPSessionClosed(validSID) {
		t.Fatal("expected closed tombstone recorded for finished XHTTP session")
	}

	// Late in-flight POST for the closed session must fail with 400 and NEVER re-insert validSID into sessions!
	rLate, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+validSID+"/2", bytes.NewReader([]byte("late-packet"))))
	if err != nil {
		t.Fatal(err)
	}
	rLate.Body.Close()
	if rLate.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on late POST to closed session, got %d", rLate.StatusCode)
	}
	srv.xhttp.mu.Lock()
	_, resurrected := srv.xhttp.sessions[validSID]
	srv.xhttp.mu.Unlock()
	if resurrected {
		t.Fatal("late POST resurrected a closed XHTTP session!")
	}

	// 3. Unauthenticated session creation flood must hit xhttpMaxUnauthSessions (503) and keep memory bounded.
	rejected503 := 0
	for i := 0; i < xhttpMaxUnauthSessions+20; i++ {
		sid := fmt.Sprintf("flood-sid-%04d", i)
		rf, ferr := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid+"/1", bytes.NewReader([]byte("tiny"))))
		if ferr != nil {
			t.Fatal(ferr)
		}
		rf.Body.Close()
		if rf.StatusCode == http.StatusServiceUnavailable {
			rejected503++
		}
	}
	if rejected503 == 0 {
		t.Fatal("expected 503 ServiceUnavailable once xhttpMaxUnauthSessions was reached")
	}
	srv.xhttp.mu.Lock()
	sessCount := len(srv.xhttp.sessions)
	srv.xhttp.mu.Unlock()
	if sessCount > xhttpMaxUnauthSessions {
		t.Fatalf("unauthenticated session flood exceeded cap: got %d > %d", sessCount, xhttpMaxUnauthSessions)
	}
}

func encodeGRPCGunFrame(payload []byte) []byte {
	var varLen [10]byte
	vn := binary.PutUvarint(varLen[:], uint64(len(payload)))
	msgLen := 1 + vn + len(payload)
	out := make([]byte, 5+msgLen)
	out[0] = 0x00
	binary.BigEndian.PutUint32(out[1:5], uint32(msgLen))
	out[5] = 0x0a
	copy(out[6:6+vn], varLen[:vn])
	copy(out[6+vn:], payload)
	return out
}

func readGRPCGunPayload(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	if len(msg) == 0 || msg[0] != 0x0a {
		return nil, errors.New("unexpected protobuf tag")
	}
	plen, vn := binary.Uvarint(msg[1:])
	if vn <= 0 || int(plen) > len(msg)-1-vn {
		return nil, errors.New("invalid protobuf length")
	}
	return msg[1+vn : 1+vn+int(plen)], nil
}

func TestXHTTPGRPCAndNaiveForwardedRealClientIPAndAuthBan(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()

	attackerIP := netip.MustParseAddr("203.0.113.77")
	legitIP := "198.51.100.88"
	proxyLoopback := netip.MustParseAddr("127.0.0.1")

	t.Run("xhttp", func(t *testing.T) {
		cfg := config.Default()
		cfg.ForceCloseSSL = true
		cfg.InvalidAccessEnable = true
		cfg.InvalidAccessCount = 2
		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "realip-pass", RemainBytes: -1}})
		port := freeTCPPort(t)
		spec := &panel.NodeSpec{Protocol: "trojan", Network: "xhttp", WSPath: "/xh", XHTTPMode: "stream-one", ListenIP: "127.0.0.1", ServerPort: port}
		srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		cli, base := xhttpClient(port, false, true)
		badHdr := trojanRequest("wrong-pass", echoHost, echoPort)
		for i := 0; i < 2; i++ {
			req := xhttpReq(http.MethodPost, base+"/xh/", bytes.NewReader(badHdr))
			req.Header.Set("CF-Connecting-IP", attackerIP.String())
			if r, derr := cli.Do(req); derr == nil {
				r.Body.Close()
			}
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && !srv.isBannedIP(attackerIP) {
			time.Sleep(10 * time.Millisecond)
		}
		if !srv.isBannedIP(attackerIP) {
			t.Fatal("expected attacker CF-Connecting-IP 203.0.113.77 to be banned")
		}
		if srv.isBannedIP(proxyLoopback) {
			t.Fatal("CDN/reverse-proxy peer IP 127.0.0.1 must NEVER be banned!")
		}

		// Legitimate user through the exact same 127.0.0.1 reverse proxy must succeed and record 198.51.100.88!
		pr, pw := io.Pipe()
		defer pw.Close()
		req := xhttpReq(http.MethodPost, base+"/xh/", pr)
		req.Header.Set("CF-Connecting-IP", legitIP)
		respCh := make(chan *http.Response, 1)
		go func() {
			r, _ := cli.Do(req)
			respCh <- r
		}()
		good := append(trojanRequest("realip-pass", echoHost, echoPort), []byte("ok-xhttp")...)
		_, _ = pw.Write(good)
		resp := <-respCh
		if resp == nil {
			t.Fatal("legitimate user request failed")
		}
		defer resp.Body.Close()
		got := make([]byte, 8)
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != "ok-xhttp" {
			t.Fatalf("unexpected reply %q %v", got, err)
		}
		alive := users[0].SnapshotAliveIPs(60)
		if len(alive) != 1 || alive[0] != legitIP {
			t.Fatalf("expected tracked online IP [%s], got %v", legitIP, alive)
		}
	})

	t.Run("grpc", func(t *testing.T) {
		cfg := config.Default()
		cfg.ForceCloseSSL = true
		cfg.InvalidAccessEnable = true
		cfg.InvalidAccessCount = 2
		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "grpc-realip-pass", RemainBytes: -1}})
		port := freeTCPPort(t)
		spec := &panel.NodeSpec{Protocol: "trojan", Network: "grpc", GRPCServiceName: "gun", ListenIP: "127.0.0.1", ServerPort: port}
		srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		cli, base := xhttpClient(port, false, true)
		badFrame := encodeGRPCGunFrame(trojanRequest("wrong-pass", echoHost, echoPort))
		for i := 0; i < 2; i++ {
			req, _ := http.NewRequest(http.MethodPost, base+"/gun/Tun", bytes.NewReader(badFrame))
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("X-Forwarded-For", attackerIP.String())
			if r, derr := cli.Do(req); derr == nil {
				r.Body.Close()
			}
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && !srv.isBannedIP(attackerIP) {
			time.Sleep(10 * time.Millisecond)
		}
		if !srv.isBannedIP(attackerIP) || srv.isBannedIP(proxyLoopback) {
			t.Fatalf("grpc ban mismatch: attacker=%v proxy=%v", srv.isBannedIP(attackerIP), srv.isBannedIP(proxyLoopback))
		}

		pr, pw := io.Pipe()
		defer pw.Close()
		req, _ := http.NewRequest(http.MethodPost, base+"/gun/Tun", pr)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("X-Forwarded-For", legitIP)
		respCh := make(chan *http.Response, 1)
		go func() {
			r, _ := cli.Do(req)
			respCh <- r
		}()
		goodPayload := append(trojanRequest("grpc-realip-pass", echoHost, echoPort), []byte("ok-grpc")...)
		_, _ = pw.Write(encodeGRPCGunFrame(goodPayload))
		resp := <-respCh
		if resp == nil {
			t.Fatal("legit grpc request failed")
		}
		defer resp.Body.Close()
		got, err := readGRPCGunPayload(resp.Body)
		if err != nil || string(got) != "ok-grpc" {
			t.Fatalf("grpc echo mismatch: %q %v", got, err)
		}
		alive := users[0].SnapshotAliveIPs(60)
		if len(alive) != 1 || alive[0] != legitIP {
			t.Fatalf("expected grpc online IP [%s], got %v", legitIP, alive)
		}
	})

	t.Run("naive-h2-and-peek-timeout", func(t *testing.T) {
		cfg := config.Default()
		cfg.CertMode = "self"
		cfg.InvalidAccessEnable = true
		cfg.InvalidAccessCount = 2
		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "naive-pass", RemainBytes: -1}})
		port := freeTCPPort(t)
		spec := &panel.NodeSpec{Protocol: "naive", TLSMode: 1, ServerName: "localhost", ListenIP: "127.0.0.1", ServerPort: port}
		srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("naive", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		h2Tr := &http2.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
			DialTLSContext: func(ctx context.Context, network, _ string, tlsCfg *tls.Config) (net.Conn, error) {
				return (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tlsCfg}).DialContext(ctx, network, proxyAddr)
			},
		}
		defer h2Tr.CloseIdleConnections()
		target := net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort)))

		// 2 failed auth attempts from attacker IP behind proxy
		for i := 0; i < 2; i++ {
			req, _ := http.NewRequest(http.MethodConnect, "https://"+target, nil)
			req.Host = target
			req.Header.Set("Padding", "~~~~~~")
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:wrong")))
			req.Header.Set("CF-Connecting-IP", attackerIP.String())
			if r, derr := h2Tr.RoundTrip(req); derr == nil {
				r.Body.Close()
			}
		}
		if !srv.isBannedIP(attackerIP) || srv.isBannedIP(proxyLoopback) {
			t.Fatalf("naive ban mismatch: attacker=%v proxy=%v", srv.isBannedIP(attackerIP), srv.isBannedIP(proxyLoopback))
		}

		// Legitimate Naive HTTP/2 CONNECT that pauses 300ms (> 150ms peekInitialPayload timeout!)
		// before sending its first Naive-padded payload: must NOT latch HTTP/2 read deadline!
		pr, pw := io.Pipe()
		defer pw.Close()
		req, _ := http.NewRequest(http.MethodConnect, "https://"+target, pr)
		req.Host = target
		req.Header.Set("Padding", "~~~~~~")
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:naive-pass")))
		req.Header.Set("CF-Connecting-IP", legitIP)

		resp, err := h2Tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("naive CONNECT failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("naive CONNECT status=%d", resp.StatusCode)
		}

		// Wait >150ms so server's peekInitialPayload hits SetReadDeadline timeout on naiveH2Conn!
		time.Sleep(260 * time.Millisecond)

		var clientPad naivePadding
		msg := []byte("naive-after-peek-timeout")
		if _, err := clientPad.write(pw, msg); err != nil {
			t.Fatalf("naive write failed: %v", err)
		}
		got := make([]byte, len(msg))
		var readOff int
		for readOff < len(got) {
			n, rerr := clientPad.read(resp.Body, got[readOff:])
			readOff += n
			if rerr != nil && readOff < len(got) {
				t.Fatalf("naive read after peek timeout failed (off=%d): %v", readOff, rerr)
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("naive echo mismatch: got %q want %q", got, msg)
		}
		alive := users[0].SnapshotAliveIPs(60)
		if len(alive) != 1 || alive[0] != legitIP {
			t.Fatalf("expected naive online IP [%s], got %v", legitIP, alive)
		}
	})
}

type latchedTimeoutConn struct {
	net.Conn
	reads atomic.Int32
}

func (c *latchedTimeoutConn) Read(_ []byte) (int, error) {
	c.reads.Add(1)
	return 0, timeoutErr{}
}
func (c *latchedTimeoutConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *latchedTimeoutConn) Close() error                { return nil }
func (c *latchedTimeoutConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (c *latchedTimeoutConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
}
func (c *latchedTimeoutConn) SetDeadline(_ time.Time) error      { return nil }
func (c *latchedTimeoutConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *latchedTimeoutConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestReadFullActiveAndUDPHandlersBreakOnLatchedFastTimeout(t *testing.T) {
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	lc := &latchedTimeoutConn{}
	var buf [8]byte
	start := time.Now()
	err := readFullActive(lc, lc, buf[:], 30*time.Second, &lastActive, nil)
	if err == nil {
		t.Fatal("expected timeout error from readFullActive")
	}
	if time.Since(start) > 200*time.Millisecond || lc.reads.Load() > 4 {
		t.Fatalf("readFullActive spun on latched deadline: reads=%d elapsed=%v", lc.reads.Load(), time.Since(start))
	}

	// Verify handleTrojanUDP and serveUoT also trip the 2-fast-timeout circuit breaker immediately.
	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "spin-u", RemainBytes: -1}})
	srv, err := NewServer(cfg, &panel.NodeSpec{Protocol: "trojan", ServerPort: 10001}, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}

	tc := &latchedTimeoutConn{}
	srv.handleTrojanUDP(tc, users[0])
	if tc.reads.Load() > 4 {
		t.Fatalf("handleTrojanUDP spun on latched deadline: reads=%d", tc.reads.Load())
	}

	uc := &latchedTimeoutConn{}
	srv.serveUoT(uc, users[0], false)
	if uc.reads.Load() > 4 {
		t.Fatalf("serveUoT spun on latched deadline: reads=%d", uc.reads.Load())
	}
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recordingConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	// Yield briefly on the very first write so concurrent callers exercise the sentResp race window.
	first := r.buf.Len() == 0
	if first {
		time.Sleep(200 * time.Microsecond)
	}
	n, err := r.buf.Write(p)
	r.mu.Unlock()
	return n, err
}

func TestVLESSRespConnConcurrentWriteHeaderFirst(t *testing.T) {
	for iter := 0; iter < 30; iter++ {
		rec := &recordingConn{}
		vc := &vlessRespConn{Conn: rec}

		var wg sync.WaitGroup
		for g := 0; g < 12; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				if id == 0 {
					_ = vc.FlushResponseHeader()
				}
				payload := []byte{byte('A' + id), byte('a' + id)}
				if _, err := vc.Write(payload); err != nil {
					t.Errorf("Write failed: %v", err)
				}
			}(g)
		}
		wg.Wait()

		out := rec.buf.Bytes()
		if len(out) != 2+12*2 {
			t.Fatalf("iter %d: unexpected total bytes %d, want %d", iter, len(out), 2+24)
		}
		if out[0] != 0x00 || out[1] != 0x00 {
			t.Fatalf("iter %d: VLESS [0x00, 0x00] header was NOT written first! prefix=%x", iter, out[:4])
		}
		for i := 2; i < len(out); i++ {
			if out[i] == 0x00 {
				t.Fatalf("iter %d: stray 0x00 byte at offset %d (%x)", iter, i, out)
			}
		}
	}
}

func TestHotRingConcurrentHandshakeAndUpdateUsersNoRace(t *testing.T) {
	var users []*stats.UserEntry
	for i := 1; i <= 32; i++ {
		users = append(users, stats.NewUserEntry(i, fmt.Sprintf("pw-%d", i), 0, 0, 0, false))
	}
	cfg := config.Default()
	spec := &panel.NodeSpec{Protocol: "shadowsocks", Cipher: "chacha20-ietf-poly1305", ServerPort: 10088}
	srv, err := NewServer(cfg, spec, stats.NewTracker(cfg), BuildUserIndexForCipher("shadowsocks", spec.Cipher, users), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(seed int) {
			defer wg.Done()
			k := seed
			for {
				select {
				case <-stop:
					return
				default:
					idx := srv.userIdx.Load()
					pos := k % len(idx.SSUsers)
					idx.HotRing.Promote(pos)
					idx.HotRing.Touch((k % 16) + 4)
					if enc := int(idx.HotRing.slots[0].Load()); enc > 0 && enc-1 >= len(idx.SSUsers) {
						t.Errorf("out-of-range HotRing index %d for len=%d", enc-1, len(idx.SSUsers))
					}
					k++
				}
			}
		}(w)
	}

	for round := 0; round < 40; round++ {
		rotated := append([]*stats.UserEntry(nil), users[round%8:]...)
		newIdx := BuildUserIndexForCipher("shadowsocks", spec.Cipher, rotated)
		srv.UpdateUsers(newIdx)
	}
	close(stop)
	wg.Wait()
}

func TestHy2EffectiveServerTxBpsClampsUntrustedAndUserNodeLimits(t *testing.T) {
	// Huge untrusted client CC-RX with up_mbps=0 must be clamped to hy2MaxUntrustedClientRxBps (1 Gbps = 125 MB/s).
	if got := hy2EffectiveServerTxBps("999999999999", 0, false, 0, 0); got != hy2MaxUntrustedClientRxBps {
		t.Fatalf("expected untrusted ceiling %d, got %d", hy2MaxUntrustedClientRxBps, got)
	}
	// Clamped by user speed_limit (5 MB/s) and node_speed_limit (3 MB/s).
	if got := hy2EffectiveServerTxBps("50000000", 1000, false, 5_000_000, 0); got != 5_000_000 {
		t.Fatalf("expected user speed limit 5000000, got %d", got)
	}
	if got := hy2EffectiveServerTxBps("50000000", 1000, false, 5_000_000, 3_000_000); got != 3_000_000 {
		t.Fatalf("expected node speed limit 3000000, got %d", got)
	}
}

func TestShadowsocksUDPActiveUserSurvivesGarbageFlood(t *testing.T) {
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()
	echoPort := uint16(echoPC.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		var b [2048]byte
		for {
			n, addr, rerr := echoPC.ReadFrom(b[:])
			if rerr != nil {
				return
			}
			_, _ = echoPC.WriteTo(b[:n], addr)
		}
	}()

	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	const totalUsers = 300
	specs := make([]stats.SyncUserSpec, 0, totalUsers)
	for i := 1; i <= totalUsers; i++ {
		specs = append(specs, stats.SyncUserSpec{
			ID:          i,
			UUIDOrPass:  fmt.Sprintf("ss-udp-flood-user-%04d", i),
			RemainBytes: -1,
		})
	}
	users, _, _, _ := tr.ReconcileUsers(specs)

	port := freeLocalPort(t, "udp")
	spec := &panel.NodeSpec{
		Protocol:   "shadowsocks",
		Cipher:     "chacha20-ietf-poly1305",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
	}
	idx := BuildUserIndexForCipher("shadowsocks", spec.Cipher, users)
	srv, err := NewServer(cfg, spec, tr, idx, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	cs, _ := parseSSCipher(spec.Cipher)
	activeMK := deriveSSKeyExact("ss-udp-flood-user-0300", cs.keySize, false)

	buildSSUDPPkt := func(msg []byte) []byte {
		salt := make([]byte, cs.saltSize)
		_, _ = rand.Read(salt)
		var sk [32]byte
		deriveSSSubkey(cs, activeMK, salt, sk[:cs.keySize])
		aead, _ := cs.makeAEAD(sk[:cs.keySize])
		var plain []byte
		plain = append(plain, 0x01, 127, 0, 0, 1)
		plain = binary.BigEndian.AppendUint16(plain, echoPort)
		plain = append(plain, msg...)
		var zn [12]byte
		out := append([]byte(nil), salt...)
		return aead.Seal(out, zn[:], plain, nil)
	}

	activePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer activePC.Close()

	exchangeOne := func(msg string) {
		t.Helper()
		pkt := buildSSUDPPkt([]byte(msg))
		if _, err := activePC.WriteTo(pkt, srvAddr); err != nil {
			t.Fatal(err)
		}
		var rbuf [512]byte
		_ = activePC.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := activePC.ReadFrom(rbuf[:])
		if err != nil {
			t.Fatalf("active UDP user timed out under flood (%s): %v", msg, err)
		}
		var sk [32]byte
		deriveSSSubkey(cs, activeMK, rbuf[:cs.saltSize], sk[:cs.keySize])
		aead, _ := cs.makeAEAD(sk[:cs.keySize])
		var zn [12]byte
		plain, err := aead.Open(nil, zn[:], rbuf[cs.saltSize:n], nil)
		if err != nil || !bytes.HasSuffix(plain, []byte(msg)) {
			t.Fatalf("active UDP reply decrypt mismatch: plain=%q err=%v", plain, err)
		}
	}

	// Warm active user into ipHints / HotRing via offloaded cold scan.
	exchangeOne("warmup-0")

	// Blast 250 garbage UDP packets from a separate socket concurrently with active user queries.
	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		floodPC, ferr := net.ListenPacket("udp", "127.0.0.1:0")
		if ferr != nil {
			return
		}
		defer floodPC.Close()
		garbage := make([]byte, 96)
		for i := 0; i < 250; i++ {
			_, _ = rand.Read(garbage)
			_, _ = floodPC.WriteTo(garbage, srvAddr)
			if i%32 == 31 {
				time.Sleep(250 * time.Microsecond)
			}
		}
	}()

	for i := 1; i <= 8; i++ {
		exchangeOne(fmt.Sprintf("active-under-flood-%d", i))
	}
	<-floodDone
}

func TestSS2022NonEIHUDPActiveUserSurvivesGarbageFlood(t *testing.T) {
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()
	echoPort := uint16(echoPC.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		var b [2048]byte
		for {
			n, addr, rerr := echoPC.ReadFrom(b[:])
			if rerr != nil {
				return
			}
			_, _ = echoPC.WriteTo(b[:n], addr)
		}
	}()

	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	const totalUsers = 120
	specs := make([]stats.SyncUserSpec, 0, totalUsers)
	var activeKey []byte
	for i := 1; i <= totalUsers; i++ {
		rawKey := make([]byte, 16)
		binary.BigEndian.PutUint64(rawKey[0:8], uint64(0x20220000+i))
		binary.BigEndian.PutUint64(rawKey[8:16], uint64(0xabcdef00+i))
		b64 := base64.StdEncoding.EncodeToString(rawKey)
		if i == totalUsers {
			activeKey = rawKey
		}
		specs = append(specs, stats.SyncUserSpec{
			ID:          i,
			UUIDOrPass:  b64,
			RemainBytes: -1,
		})
	}
	users, _, _, _ := tr.ReconcileUsers(specs)

	port := freeLocalPort(t, "udp")
	spec := &panel.NodeSpec{
		Protocol:   "shadowsocks",
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "", // Non-EIH mode!
		ListenIP:   "127.0.0.1",
		ServerPort: port,
	}
	idx := BuildUserIndexForCipher("shadowsocks", spec.Cipher, users)
	srv, err := NewServer(cfg, spec, tr, idx, acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	srvAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	cs, _ := parseSSCipher(spec.Cipher)
	uBlk, _ := aes.NewCipher(activeKey)
	var clientSIDBytes [8]byte
	_, _ = rand.Read(clientSIDBytes[:])
	var subkey [32]byte
	deriveSSSubkey(cs, activeKey, clientSIDBytes[:], subkey[:cs.keySize])
	cAEAD, _ := cs.makeAEAD(subkey[:cs.keySize])

	activePC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer activePC.Close()

	var pktID uint64
	exchange2022 := func(msg string) {
		t.Helper()
		pid := pktID
		pktID++

		var hdrPlain [16]byte
		copy(hdrPlain[0:8], clientSIDBytes[:])
		binary.BigEndian.PutUint64(hdrPlain[8:16], pid)

		var bodyPlain []byte
		bodyPlain = append(bodyPlain, ss22HeaderTypeClient)
		bodyPlain = binary.BigEndian.AppendUint64(bodyPlain, uint64(time.Now().Unix()))
		bodyPlain = binary.BigEndian.AppendUint16(bodyPlain, 0) // padLen = 0
		bodyPlain = append(bodyPlain, 0x01, 127, 0, 0, 1)
		bodyPlain = binary.BigEndian.AppendUint16(bodyPlain, echoPort)
		bodyPlain = append(bodyPlain, msg...)

		out := make([]byte, 16, 16+len(bodyPlain)+16)
		uBlk.Encrypt(out[:16], hdrPlain[:])
		var nonce [12]byte
		copy(nonce[:], hdrPlain[4:16])
		out = cAEAD.Seal(out, nonce[:], bodyPlain, nil)

		if _, err := activePC.WriteTo(out, srvAddr); err != nil {
			t.Fatal(err)
		}
		var rbuf [512]byte
		_ = activePC.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := activePC.ReadFrom(rbuf[:])
		if err != nil {
			t.Fatalf("non-EIH SS2022 active user timed out (%s): %v", msg, err)
		}
		var rHdr [16]byte
		uBlk.Decrypt(rHdr[:], rbuf[:16])
		var srvSK [32]byte
		deriveSSSubkey(cs, activeKey, rHdr[0:8], srvSK[:cs.keySize])
		sAEAD, _ := cs.makeAEAD(srvSK[:cs.keySize])
		var rNonce [12]byte
		copy(rNonce[:], rHdr[4:16])
		dec, err := sAEAD.Open(nil, rNonce[:], rbuf[16:n], nil)
		if err != nil || !bytes.HasSuffix(dec, []byte(msg)) {
			t.Fatalf("non-EIH SS2022 reply mismatch: %q %v", dec, err)
		}
	}

	exchange2022("ss22-warmup")

	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		floodPC, ferr := net.ListenPacket("udp", "127.0.0.1:0")
		if ferr != nil {
			return
		}
		defer floodPC.Close()
		garbage := make([]byte, 80)
		for i := 0; i < 200; i++ {
			_, _ = rand.Read(garbage)
			_, _ = floodPC.WriteTo(garbage, srvAddr)
			if i%32 == 31 {
				time.Sleep(250 * time.Microsecond)
			}
		}
	}()

	for i := 1; i <= 6; i++ {
		exchange2022(fmt.Sprintf("ss22-active-%d", i))
	}
	<-floodDone
}
