package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/config"
	"github.com/xmg665/xoga/internal/panel"
	"github.com/xmg665/xoga/internal/stats"
)

// Regression (M2): a short SNI-peek timeout firing mid-AEAD-chunk must preserve
// already-read bytes and resume decryption cleanly on the next Read without
// corrupting the stream or overwriting caller deadlines.
func TestVMessMidChunkTimeoutPreservesStream(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	var reqKey, reqIV [16]byte
	_, _ = rand.Read(reqKey[:])
	_, _ = rand.Read(reqIV[:])

	vc, err := newVMessStreamConn(srvConn, srvConn, reqKey, reqIV, 0x22, 0x05, 0x03, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer vc.releaseReadBuf()

	// Build a valid AES-128-GCM VMess chunk with chunk masking (opt=0x05)
	plainMsg := []byte("hello-split-vmess-aead-chunk-payload!")
	blk, _ := aes.NewCipher(reqKey[:])
	gcm, _ := cipher.NewGCM(blk)
	var nonce [12]byte
	copy(nonce[2:12], reqIV[2:12])
	sealed := gcm.Seal(nil, nonce[:], plainMsg, nil)

	// Compute the first Shake128 size mask
	tmpVC, _ := newVMessStreamConn(cliConn, cliConn, reqKey, reqIV, 0x22, 0x05, 0x03, false, false)
	sizeMask := tmpVC.nextMask(tmpVC.readMask)

	var frame bytes.Buffer
	var sz [2]byte
	binary.BigEndian.PutUint16(sz[:], uint16(len(sealed))^sizeMask)
	frame.Write(sz[:])
	frame.Write(sealed)
	raw := frame.Bytes()

	// Send header + first 7 bytes of ciphertext, pause 120ms, then send remainder
	go func() {
		_, _ = cliConn.Write(raw[:2+7])
		time.Sleep(120 * time.Millisecond)
		_, _ = cliConn.Write(raw[2+7:])
	}()

	// First Read with a 40ms deadline (simulates 150ms SNI peek timing out mid-chunk)
	_ = vc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 128)
	n, rerr := vc.Read(buf)
	var ne net.Error
	if n != 0 || !errors.As(rerr, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout on partial chunk, got n=%d err=%v", n, rerr)
	}

	// Next Read after clearing deadline must seamlessly resume and decrypt intact payload
	_ = vc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, rerr = vc.Read(buf)
	if rerr != nil {
		t.Fatalf("resumed VMess Read failed: %v", rerr)
	}
	if !bytes.Equal(buf[:n], plainMsg) {
		t.Fatalf("decrypted mismatch: got %q want %q", buf[:n], plainMsg)
	}
}

// Regression (M2): Shadowsocks AEAD Read must preserve partial encrypted length
// headers and partial chunk bodies across short timeouts without stream desync.
func TestShadowsocksMidChunkTimeoutPreservesStream(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	cs, err := parseSSCipher("aes-128-gcm")
	if err != nil {
		t.Fatal(err)
	}
	subkey := make([]byte, 16)
	_, _ = rand.Read(subkey)
	aead, err := cs.makeAEAD(subkey)
	if err != nil {
		t.Fatal(err)
	}

	ssConn := &ssAEADStreamConn{
		Conn:     srvConn,
		cs:       cs,
		readAEAD: aead,
	}
	defer ssConn.Close()

	plainMsg := []byte("hello-split-shadowsocks-aead-chunk!")
	var n0, n1 [12]byte
	n1[0] = 1
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(plainMsg)))
	encLen := aead.Seal(nil, n0[:], lenPlain[:], nil)
	encBody := aead.Seal(nil, n1[:], plainMsg, nil)
	raw := append(encLen, encBody...)

	// Split both mid-header (at byte 9) and mid-body (at byte 18+8)
	go func() {
		_, _ = cliConn.Write(raw[:9])
		time.Sleep(80 * time.Millisecond)
		_, _ = cliConn.Write(raw[9 : 18+8])
		time.Sleep(80 * time.Millisecond)
		_, _ = cliConn.Write(raw[18+8:])
	}()

	buf := make([]byte, 128)
	var ne net.Error

	_ = ssConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if n, err := ssConn.Read(buf); n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout mid-header, got n=%d err=%v", n, err)
	}

	_ = ssConn.SetReadDeadline(time.Now().Add(90 * time.Millisecond))
	if n, err := ssConn.Read(buf); n != 0 || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout mid-body, got n=%d err=%v", n, err)
	}

	_ = ssConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := ssConn.Read(buf)
	if err != nil {
		t.Fatalf("resumed SS Read failed: %v", err)
	}
	if !bytes.Equal(buf[:n], plainMsg) {
		t.Fatalf("decrypted SS mismatch: got %q want %q", buf[:n], plainMsg)
	}
}

// Regression: malicious protobuf length varint must not integer-overflow and panic.
func TestDecodeVLESSAddonFlowMaliciousVarint(t *testing.T) {
	// field 1 (wire type 2 = 0x0a), varint = 0x7fffffffffffffff
	malicious := []byte{0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 'x'}
	if got := decodeVLESSAddonFlow(malicious); got != "" {
		t.Fatalf("expected empty flow for overflow varint, got %q", got)
	}
}

type ssEOFAndWriteRecordConn struct {
	net.Conn
	readBuf    []byte
	eofOnLast  bool
	writes     [][]byte
	failNext   error
	partialLen int
}

func (c *ssEOFAndWriteRecordConn) Read(p []byte) (int, error) {
	if len(c.readBuf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	if len(c.readBuf) == 0 && c.eofOnLast {
		return n, io.EOF
	}
	return n, nil
}

func (c *ssEOFAndWriteRecordConn) Write(p []byte) (int, error) {
	if c.failNext != nil {
		err := c.failNext
		c.failNext = nil
		return 0, err
	}
	if c.partialLen > 0 && c.partialLen < len(p) {
		n := c.partialLen
		c.partialLen = 0
		c.writes = append(c.writes, append([]byte(nil), p[:n]...))
		return n, io.ErrShortWrite
	}
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestShadowsocksServerReadEOFOnFinalChunkAndCoalescedWrite(t *testing.T) {
	cs, err := parseSSCipher("chacha20-ietf-poly1305")
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	subkey := make([]byte, 32)
	_, _ = rand.Read(subkey)
	readAEAD, err := cs.makeAEAD(subkey)
	if err != nil {
		t.Fatal(err)
	}

	plainMsg := []byte("final-chunk-delivered-with-eof-on-chacha20")
	var n0, n1 [12]byte
	n1[0] = 1
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(plainMsg)))
	wire := append(readAEAD.Seal(nil, n0[:], lenPlain[:], nil), readAEAD.Seal(nil, n1[:], plainMsg, nil)...)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	rec := &ssEOFAndWriteRecordConn{Conn: c1, readBuf: wire, eofOnLast: true}
	ssConn := &ssAEADStreamConn{
		Conn:      rec,
		cs:        cs,
		masterKey: masterKey,
		readAEAD:  readAEAD,
	}
	defer ssConn.Close()

	if ssConn.CanHalfCloseWrite() {
		t.Fatal("ssAEADStreamConn must not advertise TCP half-close")
	}

	// 1. Final chunk arriving together with io.EOF must be decrypted and returned, not dropped.
	got := make([]byte, len(plainMsg)+16)
	n, err := ssConn.Read(got)
	if err != nil || !bytes.Equal(got[:n], plainMsg) {
		t.Fatalf("expected final chunk %q with nil err, got %q err=%v", plainMsg, got[:n], err)
	}
	if n2, err2 := ssConn.Read(got); n2 != 0 || !errors.Is(err2, io.EOF) {
		t.Fatalf("expected io.EOF after final chunk, got n=%d err=%v", n2, err2)
	}

	// 2. Write returning (0, timeout) must leave writeAEAD/writeNonce untouched so retry succeeds.
	rec.failNext = timeoutErr{}
	payload := []byte("coalesced-first-server-reply")
	if nw, err := ssConn.Write(payload); nw != 0 || err == nil {
		t.Fatalf("expected 0-byte timeout error, got nw=%d err=%v", nw, err)
	}
	if ssConn.writeAEAD != nil || ssConn.writeNonce != [12]byte{} {
		t.Fatal("ssAEADStreamConn mutated writeAEAD/writeNonce after 0-byte write error")
	}

	// 3. First successful Write must coalesce 32-byte salt + encrypted len + encrypted payload into 1 Write.
	if nw, err := ssConn.Write(payload); err != nil || nw != len(payload) {
		t.Fatalf("coalesced Write failed: nw=%d err=%v", nw, err)
	}
	if len(rec.writes) != 1 {
		t.Fatalf("expected salt + first chunk in 1 Write call, got %d writes", len(rec.writes))
	}
	wantWireLen := 32 + (2 + 16) + (len(payload) + 16)
	if len(rec.writes[0]) != wantWireLen {
		t.Fatalf("unexpected coalesced wire length: got %d want %d", len(rec.writes[0]), wantWireLen)
	}
	// Decrypt the coalesced wire frame to verify salt, length, payload, and nonce progression.
	var decSub [32]byte
	deriveSSSubkey(cs, masterKey, rec.writes[0][:32], decSub[:])
	decAEAD, err := cs.makeAEAD(decSub[:])
	if err != nil {
		t.Fatal(err)
	}
	var dn [12]byte
	dl, err := decAEAD.Open(nil, dn[:], rec.writes[0][32:50], nil)
	if err != nil || int(binary.BigEndian.Uint16(dl)) != len(payload) {
		t.Fatalf("failed to decrypt coalesced len: dl=%x err=%v", dl, err)
	}
	incNonce(&dn)
	dp, err := decAEAD.Open(nil, dn[:], rec.writes[0][50:], nil)
	if err != nil || !bytes.Equal(dp, payload) {
		t.Fatalf("failed to decrypt coalesced payload: got %q err=%v", dp, err)
	}

	// 4. Partial wire write must mark writeBroken so subsequent writes fail instead of desyncing nonces.
	rec.partialLen = 5
	if _, err := ssConn.Write([]byte("second")); err == nil {
		t.Fatal("expected error on partial wire write")
	}
	if _, err := ssConn.Write([]byte("third")); err == nil {
		t.Fatal("expected writeBroken error after partial write")
	}
}

func TestShadowsocksSharedExitIPHotRing(t *testing.T) {
	echoHost, echoPort, closeEcho := startEchoTCPServer(t)
	defer closeEcho()

	cfg := config.Default()
	tr := stats.NewTracker(cfg)
	specs := make([]stats.SyncUserSpec, 600)
	for i := range specs {
		specs[i] = stats.SyncUserSpec{
			ID:          i + 1,
			UUIDOrPass:  "ss-user-pass-" + strconv.Itoa(i+1),
			RemainBytes: -1,
		}
	}
	users, _, _, _ := tr.ReconcileUsers(specs)
	port := freeTCPPort(t)
	nodeSpec := &panel.NodeSpec{
		Protocol:   "shadowsocks",
		Cipher:     "chacha20-ietf-poly1305",
		Network:    "tcp",
		ListenIP:   "127.0.0.1",
		ServerPort: port,
	}
	srv, err := NewServer(cfg, nodeSpec, tr, BuildUserIndexForCipher("shadowsocks", nodeSpec.Cipher, users), acl.NewEngine(false, "", "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cs, err := parseSSCipher("chacha20-ietf-poly1305")
	if err != nil {
		t.Fatal(err)
	}

	dialSS := func(pass string, msg []byte) {
		t.Helper()
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))

		mk := evpBytesToKey(pass, 32)
		var salt [32]byte
		_, _ = rand.Read(salt[:])
		var sk [32]byte
		deriveSSSubkey(cs, mk, salt[:], sk[:])
		encAEAD, err := cs.makeAEAD(sk[:])
		if err != nil {
			t.Fatal(err)
		}
		var req bytes.Buffer
		req.WriteByte(0x01)
		req.Write(net.ParseIP(echoHost).To4())
		_ = binary.Write(&req, binary.BigEndian, echoPort)
		req.Write(msg)
		plain := req.Bytes()

		var wn [12]byte
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(plain)))
		wire := append([]byte(nil), salt[:]...)
		wire = encAEAD.Seal(wire, wn[:], lb[:], nil)
		incNonce(&wn)
		wire = encAEAD.Seal(wire, wn[:], plain, nil)
		if _, err := c.Write(wire); err != nil {
			t.Fatal(err)
		}

		var srvSalt [32]byte
		if _, err := io.ReadFull(c, srvSalt[:]); err != nil {
			t.Fatalf("read server salt: %v", err)
		}
		var dsk [32]byte
		deriveSSSubkey(cs, mk, srvSalt[:], dsk[:])
		decAEAD, err := cs.makeAEAD(dsk[:])
		if err != nil {
			t.Fatal(err)
		}
		var rn [12]byte
		var encLen [18]byte
		if _, err := io.ReadFull(c, encLen[:]); err != nil {
			t.Fatalf("read reply len: %v", err)
		}
		pl, err := decAEAD.Open(nil, rn[:], encLen[:], nil)
		if err != nil {
			t.Fatalf("decrypt reply len: %v", err)
		}
		incNonce(&rn)
		encBody := make([]byte, int(binary.BigEndian.Uint16(pl))+16)
		if _, err := io.ReadFull(c, encBody); err != nil {
			t.Fatalf("read reply body: %v", err)
		}
		reply, err := decAEAD.Open(nil, rn[:], encBody, nil)
		if err != nil || !bytes.Equal(reply, msg) {
			t.Fatalf("reply mismatch: got %q want %q err=%v", reply, msg, err)
		}
	}

	// Alternating cold users from the same exit IP (127.0.0.1) must both populate hotRing and succeed cleanly.
	dialSS("ss-user-pass-450", []byte("user-450-first"))
	dialSS("ss-user-pass-580", []byte("user-580-first"))
	dialSS("ss-user-pass-450", []byte("user-450-second-via-hotring"))
	dialSS("ss-user-pass-580", []byte("user-580-second-via-hotring"))

	found450, found580 := false, false
	for i := 0; i < hotRingSize; i++ {
		v := srv.hotRing.slots[i].Load()
		if v == 450 { // 0-based idx 449 -> stored as 450
			found450 = true
		}
		if v == 580 { // 0-based idx 579 -> stored as 580
			found580 = true
		}
	}
	if !found450 || !found580 {
		t.Fatalf("expected both active users to be promoted into hotRing (450=%v, 580=%v)", found450, found580)
	}
}
