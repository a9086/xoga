package protocol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	utls "github.com/xtls/utls"
	"golang.org/x/net/http2"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

func trojanRequest(pass, host string, port uint16) []byte {
	h := sha256.Sum224([]byte(pass))
	var b bytes.Buffer
	b.WriteString(hex.EncodeToString(h[:]))
	b.WriteString("\r\n")
	b.WriteByte(1) // CONNECT
	ip := net.ParseIP(host).To4()
	b.WriteByte(1)
	b.Write(ip)
	_ = binary.Write(&b, binary.BigEndian, port)
	b.WriteString("\r\n")
	return b.Bytes()
}

func startXHTTPTrojan(t *testing.T, tlsOn bool, mode string) int {
	t.Helper()
	cfg := config.Default()
	if tlsOn {
		cfg.CertMode = "self"
	} else {
		cfg.ForceCloseSSL = true
	}
	tr := stats.NewTracker(cfg)
	users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: "xh-pass", RemainBytes: -1}})
	port := freeTCPPort(t)
	spec := &panel.NodeSpec{Protocol: "trojan", Network: "xhttp", WSPath: "/xh", XHTTPMode: mode, ListenIP: "127.0.0.1", ServerPort: port, ServerName: "localhost"}
	if tlsOn {
		spec.TLSMode = 1
	}
	srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("trojan", users, 0), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return port
}

func xhttpClient(port int, tlsOn, h2 bool) (*http.Client, string) {
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	if tlsOn {
		base = "https://127.0.0.1:" + strconv.Itoa(port)
	}
	var rt http.RoundTripper
	switch {
	case tlsOn && h2:
		rt = &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	case !tlsOn && h2:
		rt = &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, n, a string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}}
	default:
		rt = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, MaxConnsPerHost: 4}
	}
	return &http.Client{Transport: rt, Timeout: 20 * time.Second}, base
}

func xhttpReq(method, url string, body io.Reader) *http.Request {
	req, _ := http.NewRequest(method, url, body)
	req.Header.Set("Referer", url+"?x_padding="+strings.Repeat("X", 200))
	return req
}

func xhttpEchoCheck(t *testing.T, write func([]byte), r io.Reader, rounds int) {
	t.Helper()
	for i := 0; i < rounds; i++ {
		msg := []byte(fmt.Sprintf("xhttp-round-%02d", i))
		write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("round %d: %q %v", i, got, err)
		}
	}
}

func TestXHTTPModes(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()
	hdr := trojanRequest("xh-pass", echoHost, echoPort)

	for _, tc := range []struct {
		name    string
		tls, h2 bool
		mode    string
	}{
		{"stream-one-tls-h2", true, true, "stream-one"},
		{"stream-up-tls-h2", true, true, "stream-up"},
		{"packet-up-tls-h2", true, true, "packet-up"},
		{"packet-up-h1", true, false, "packet-up"},
		{"stream-one-h2c", false, true, "auto"},
		{"packet-up-plain-h1", false, false, "auto"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := startXHTTPTrojan(t, tc.tls, tc.mode)
			cli, base := xhttpClient(port, tc.tls, tc.h2)
			mode := tc.mode
			if mode == "auto" {
				if tc.h2 {
					mode = "stream-one"
				} else {
					mode = "packet-up"
				}
			}
			switch mode {
			case "stream-one":
				pr, pw := io.Pipe()
				go func() { _, _ = pw.Write(hdr) }()
				resp, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/", pr))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatalf("status %d", resp.StatusCode)
				}
				xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 5)
				pw.Close()
			case "stream-up":
				sid := "6f1c2b9e-0d7a-4c3f-9e8b-1a2b3c4d5e6f"
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				pr, pw := io.Pipe()
				upDone := make(chan struct{})
				defer close(upDone)
				go func() {
					// Keep the upload response open: closing it resets the h2 stream.
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid, pr))
					if err == nil {
						<-upDone
						r2.Body.Close()
					}
				}()
				_, _ = pw.Write(hdr)
				xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 5)
				pw.Close()
			case "packet-up":
				sid := "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
				seq := 0
				post := func(b []byte) {
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid+"/"+strconv.Itoa(seq), bytes.NewReader(b)))
					seq++
					if err != nil {
						t.Fatal(err)
					}
					r2.Body.Close()
					if r2.StatusCode != 200 {
						t.Fatalf("post status %d", r2.StatusCode)
					}
				}
				// Uploads may arrive before the GET; send seq 0 first.
				post(hdr)
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				xhttpEchoCheck(t, post, resp.Body, 5)
			}
		})
	}

	t.Run("wrong-path-404", func(t *testing.T) {
		port := startXHTTPTrojan(t, true, "")
		cli, base := xhttpClient(port, true, true)
		resp, err := cli.Get(base + "/other")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
}

// dialTestReality performs a genuine Xray-compatible REALITY TLS 1.3 client handshake
// using uTLS HelloChrome_Auto (including X25519MLKEM768) against a local xoga REALITY listener.
func dialTestReality(ctx context.Context, addr, sni, pubKeyB64, shortIDHex string) (net.Conn, error) {
	pubRaw, err := base64.RawURLEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return nil, err
	}
	sidRaw, err := hex.DecodeString(shortIDHex)
	if err != nil {
		return nil, err
	}
	rawConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}, utls.HelloChrome_Auto)
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	if err := uConn.MarshalClientHello(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	ecdheKey := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	sharedKey, err := ecdheKey.ECDH(serverPub)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	authKey, err := hkdf.Key(sha256.New, sharedKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	blk, err := aes.NewCipher(authKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	var plain [16]byte
	plain[0], plain[1], plain[2] = 26, 11, 9
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:], sidRaw)
	aad := make([]byte, len(hello.Raw))
	copy(aad, hello.Raw)
	sealed := gcm.Seal(nil, hello.Random[20:], plain[:], aad)
	copy(hello.SessionId, sealed)
	copy(hello.Raw[39:71], sealed)

	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

func vlessTCPHeader(uuidBytes [16]byte, host string, port uint16) []byte {
	var b bytes.Buffer
	b.WriteByte(0x00)
	b.Write(uuidBytes[:])
	b.WriteByte(0x00) // addon len 0
	b.WriteByte(0x01) // TCP
	_ = binary.Write(&b, binary.BigEndian, port)
	ip := net.ParseIP(host).To4()
	b.WriteByte(0x01)
	b.Write(ip)
	return b.Bytes()
}

func TestVLESSRealityXHTTP(t *testing.T) {
	const (
		testPrivKey = "IK60eFbVnGncc1ciV2BhIUPpmeD1IFkipAMIgo1xNXo"
		testPubKey  = "SEmpCMoks3cAOlcpSh6sAPyAPLF4O2QxIP41sDwyFVI"
		testShortID = "0123abcd"
		testSNI     = "www.yahoo.co.jp"
		testUUID    = "b831381d-6324-4d53-ad4f-8cda48b30811"
	)

	// Local TLS 1.3 camouflage target for REALITY so tests need no external internet access.
	destSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("camouflage"))
	}))
	destSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
	destSrv.StartTLS()
	defer destSrv.Close()

	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()

	startNode := func(t *testing.T, mode, flow string) (int, [16]byte) {
		t.Helper()
		cfg := config.Default()
		tr := stats.NewTracker(cfg)
		users, _, _, _ := tr.ReconcileUsers([]stats.SyncUserSpec{{ID: 1, UUIDOrPass: testUUID, RemainBytes: -1}})
		port := freeTCPPort(t)
		spec := &panel.NodeSpec{
			Protocol:           "vless",
			Network:            "xhttp",
			WSPath:             "/xh",
			XHTTPMode:          mode,
			Flow:               flow,
			TLSMode:            2,
			RealityDest:        destSrv.Listener.Addr().String(),
			RealityPrivateKey:  testPrivKey,
			RealityShortIDs:    []string{testShortID},
			RealityServerNames: []string{testSNI},
			ListenIP:           "127.0.0.1",
			ServerPort:         port,
		}
		srv, err := NewServer(cfg, spec, tr, BuildUserIndexForProtocol("vless", users, 0), acl.NewEngine(false, "", "", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		return port, users[0].UUIDBytes
	}

	realityH2Client := func(port int) (*http.Client, string) {
		addr := "127.0.0.1:" + strconv.Itoa(port)
		tr := &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return dialTestReality(ctx, addr, testSNI, testPubKey, testShortID)
			},
		}
		return &http.Client{Transport: tr, Timeout: 20 * time.Second}, "https://" + addr
	}

	checkVLESSEcho := func(t *testing.T, write func([]byte), r io.Reader, hdr []byte) {
		t.Helper()
		first := []byte("vless-reality-xhttp-0")
		write(append(append([]byte(nil), hdr...), first...))
		// VLESS response begins with 2-byte [0x00, 0x00] header.
		got := make([]byte, 2+len(first))
		if _, err := io.ReadFull(r, got); err != nil {
			t.Fatalf("read first VLESS response: %v", err)
		}
		if got[0] != 0x00 || got[1] != 0x00 || !bytes.Equal(got[2:], first) {
			t.Fatalf("unexpected VLESS first reply: %x %q", got[:2], got[2:])
		}
		xhttpEchoCheck(t, write, r, 4)
	}

	for _, tc := range []struct {
		name     string
		srvMode  string
		cliMode  string
		barePath bool
		flow     string
	}{
		{"stream-one-auto", "auto", "stream-one", false, ""},
		{"stream-one-bare-path", "auto", "stream-one", true, ""},
		{"stream-one-accepted-by-stream-up-server", "stream-up", "stream-one", false, ""},
		{"stream-one-ignores-stale-vision-flow", "auto", "stream-one", false, FlowVision},
		{"stream-up", "stream-up", "stream-up", false, ""},
		{"packet-up", "packet-up", "packet-up", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, uuidBytes := startNode(t, tc.srvMode, tc.flow)
			hdr := vlessTCPHeader(uuidBytes, echoHost, echoPort)
			cli, base := realityH2Client(port)
			switch tc.cliMode {
			case "stream-one":
				pr, pw := io.Pipe()
				reqPath := "/xh/"
				if tc.barePath {
					reqPath = "/xh"
				}
				req := xhttpReq(http.MethodPost, base+reqPath, pr)
				respCh := make(chan *http.Response, 1)
				errCh := make(chan error, 1)
				go func() {
					r, err := cli.Do(req)
					if err != nil {
						errCh <- err
						return
					}
					respCh <- r
				}()
				first := []byte("vless-reality-xhttp-0")
				if _, err := pw.Write(append(append([]byte(nil), hdr...), first...)); err != nil {
					t.Fatal(err)
				}
				var resp *http.Response
				select {
				case err := <-errCh:
					t.Fatalf("stream-one Do failed: %v", err)
				case resp = <-respCh:
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d", resp.StatusCode)
				}
				got := make([]byte, 2+len(first))
				if _, err := io.ReadFull(resp.Body, got); err != nil {
					t.Fatalf("read first VLESS response: %v", err)
				}
				if got[0] != 0x00 || got[1] != 0x00 || !bytes.Equal(got[2:], first) {
					t.Fatalf("unexpected VLESS first reply: %x %q", got[:2], got[2:])
				}
				xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 4)
				_ = pw.Close()
			case "stream-up":
				sid := "11112222-3333-4444-5555-666677778888"
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatalf("stream-up GET failed: %v", err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET status %d", resp.StatusCode)
				}
				pr, pw := io.Pipe()
				upDone := make(chan struct{})
				defer close(upDone)
				go func() {
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid, pr))
					if err == nil {
						<-upDone
						r2.Body.Close()
					}
				}()
				checkVLESSEcho(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, hdr)
				_ = pw.Close()
			case "packet-up":
				sid := "aaaa1111-bbbb-2222-cccc-3333dddd4444"
				seq := 0
				post := func(b []byte) {
					r2, err := cli.Do(xhttpReq(http.MethodPost, base+"/xh/"+sid+"/"+strconv.Itoa(seq), bytes.NewReader(b)))
					seq++
					if err != nil {
						t.Fatalf("packet-up POST failed: %v", err)
					}
					r2.Body.Close()
					if r2.StatusCode != http.StatusOK {
						t.Fatalf("POST status %d", r2.StatusCode)
					}
				}
				resp, err := cli.Do(xhttpReq(http.MethodGet, base+"/xh/"+sid, nil))
				if err != nil {
					t.Fatalf("packet-up GET failed: %v", err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET status %d", resp.StatusCode)
				}
				checkVLESSEcho(t, post, resp.Body, hdr)
			}
		})
	}

	// Regression: sending VLESS header alone and pausing >150ms triggers peekInitialPayload's
	// SetReadDeadline on HTTP/2 stream-one. With resumableBodyReader, the stream must survive
	// the short read timeout cleanly without latching os.ErrDeadlineExceeded or busy-spinning.
	t.Run("stream-one-survives-peek-timeout", func(t *testing.T) {
		port, uuidBytes := startNode(t, "auto", "")
		hdr := vlessTCPHeader(uuidBytes, echoHost, echoPort)
		cli, base := realityH2Client(port)

		pr, pw := io.Pipe()
		req := xhttpReq(http.MethodPost, base+"/xh/", pr)
		respCh := make(chan *http.Response, 1)
		errCh := make(chan error, 1)
		go func() {
			r, err := cli.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			respCh <- r
		}()

		// Send ONLY the VLESS header first and pause 250ms (>150ms peekInitialPayload timeout).
		if _, err := pw.Write(hdr); err != nil {
			t.Fatal(err)
		}
		var resp *http.Response
		select {
		case err := <-errCh:
			t.Fatalf("stream-one Do failed: %v", err)
		case resp = <-respCh:
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}

		time.Sleep(250 * time.Millisecond)

		first := []byte("after-150ms-peek-timeout-payload")
		if _, err := pw.Write(first); err != nil {
			t.Fatalf("write payload after peek timeout: %v", err)
		}
		got := make([]byte, 2+len(first))
		if _, err := io.ReadFull(resp.Body, got); err != nil {
			t.Fatalf("read VLESS reply after peek timeout: %v", err)
		}
		if got[0] != 0x00 || got[1] != 0x00 || !bytes.Equal(got[2:], first) {
			t.Fatalf("unexpected reply after peek timeout: %x %q", got[:2], got[2:])
		}
		xhttpEchoCheck(t, func(b []byte) { _, _ = pw.Write(b) }, resp.Body, 2)
		_ = pw.Close()
	})
}
