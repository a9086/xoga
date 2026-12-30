package protocol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/xmg665/xoga/internal/acl"
	"github.com/xmg665/xoga/internal/bufpool"
	"github.com/xmg665/xoga/internal/relay"
	"github.com/xmg665/xoga/internal/stats"
)

type ssCipherSpec struct {
	name     string
	keySize  int
	saltSize int
	is2022   bool
	makeAEAD func(subkey []byte) (cipher.AEAD, error)
}

func parseSSCipher(method string) (ssCipherSpec, error) {
	m := strings.ToLower(strings.TrimSpace(method))
	switch m {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return ssCipherSpec{name: m, keySize: 16, saltSize: 16, makeAEAD: newAESGCM}, nil
	case "aes-256-gcm", "aead_aes_256_gcm", "":
		return ssCipherSpec{name: "aes-256-gcm", keySize: 32, saltSize: 32, makeAEAD: newAESGCM}, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305", "aead_chacha20_poly1305":
		return ssCipherSpec{name: m, keySize: 32, saltSize: 32, makeAEAD: chacha20poly1305.New}, nil
	case "2022-blake3-aes-128-gcm":
		return ssCipherSpec{name: m, keySize: 16, saltSize: 16, is2022: true, makeAEAD: newAESGCM}, nil
	case "2022-blake3-aes-256-gcm":
		return ssCipherSpec{name: m, keySize: 32, saltSize: 32, is2022: true, makeAEAD: newAESGCM}, nil
	default:
		return ssCipherSpec{}, fmt.Errorf("unsupported shadowsocks cipher %q", method)
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func deriveSSSubkey(cs ssCipherSpec, masterKey, salt, dst []byte) {
	if cs.is2022 {
		var mat [64]byte
		n := copy(mat[:], masterKey)
		n += copy(mat[n:], salt)
		blake3DeriveKey("shadowsocks 2022 session subkey", mat[:n], dst[:cs.keySize])
		return
	}
	ssHKDFSHA1(masterKey, salt, dst[:cs.keySize])
}

// hmacSHA1Small computes HMAC-SHA1(key, a||b||c) on the stack. key must be <= 64 bytes and the
// message <= 128 bytes (always true for SIP004 subkey derivation). Unlike hmac.New it does not
// allocate, which matters when a multi-user node tries every user's key on a new connection.
func hmacSHA1Small(key []byte, a, b, c []byte) [sha1.Size]byte {
	var inner [64 + 128]byte
	for i := range 64 {
		inner[i] = 0x36
	}
	for i, k := range key {
		inner[i] ^= k
	}
	n := 64
	n += copy(inner[n:], a)
	n += copy(inner[n:], b)
	n += copy(inner[n:], c)
	ih := sha1.Sum(inner[:n])
	var outer [64 + sha1.Size]byte
	for i := range 64 {
		outer[i] = 0x5c
	}
	for i, k := range key {
		outer[i] ^= k
	}
	copy(outer[64:], ih[:])
	return sha1.Sum(outer[:])
}

var ssSubkeyInfo = []byte("ss-subkey")

// ssHKDFSHA1 is HKDF-SHA1(ikm=masterKey, salt, info="ss-subkey") for outputs up to 40 bytes.
func ssHKDFSHA1(masterKey, salt, dst []byte) {
	if len(masterKey) > 64 || len(salt) > 64 || len(dst) > 2*sha1.Size {
		r := hkdf.New(sha1.New, masterKey, salt, ssSubkeyInfo)
		_, _ = io.ReadFull(r, dst)
		return
	}
	prk := hmacSHA1Small(salt, masterKey, nil, nil)
	t1 := hmacSHA1Small(prk[:], ssSubkeyInfo, []byte{1}, nil)
	n := copy(dst, t1[:])
	if n < len(dst) {
		t2 := hmacSHA1Small(prk[:], t1[:], ssSubkeyInfo, []byte{2})
		copy(dst[n:], t2[:])
	}
}

// ssSaltPrep precomputes HMAC-SHA1 inner/outer padded key blocks for a single incoming salt
// so multi-user classic AEAD scans don't re-XOR the same salt for every candidate user.
type ssSaltPrep struct {
	ipad [64]byte
	opad [64]byte
}

func prepSSSalt(salt []byte) ssSaltPrep {
	var p ssSaltPrep
	for i := range 64 {
		p.ipad[i] = 0x36
		p.opad[i] = 0x5c
	}
	for i, b := range salt {
		p.ipad[i] ^= b
		p.opad[i] ^= b
	}
	return p
}

func (p *ssSaltPrep) hkdfSHA1(masterKey, dst []byte) {
	var inner [64 + 64]byte
	copy(inner[:64], p.ipad[:])
	n := 64 + copy(inner[64:], masterKey)
	ih := sha1.Sum(inner[:n])

	var outer [64 + sha1.Size]byte
	copy(outer[:64], p.opad[:])
	copy(outer[64:], ih[:])
	prk := sha1.Sum(outer[:])

	t1 := hmacSHA1Small(prk[:], ssSubkeyInfo, []byte{1}, nil)
	copied := copy(dst, t1[:])
	if copied < len(dst) {
		t2 := hmacSHA1Small(prk[:], t1[:], ssSubkeyInfo, []byte{2})
		copy(dst[copied:], t2[:])
	}
}

func (s *Server) handleShadowsocksTCP(conn net.Conn) {
	if s.ssSpec.is2022 {
		s.handleSS2022TCP(conn)
		return
	}
	s.handleSSClassicAEADTCP(conn)
}

// handleSSClassicAEADTCP handles standard AEAD Shadowsocks (AES-128/256-GCM, ChaCha20-Poly1305).
func (s *Server) handleSSClassicAEADTCP(conn net.Conn) {
	cs := s.ssSpec
	var salt [32]byte
	if _, err := io.ReadFull(conn, salt[:cs.saltSize]); err != nil {
		return
	}
	var firstLenEnc [18]byte // 2-byte big-endian length + 16-byte AEAD tag
	if _, err := io.ReadFull(conn, firstLenEnc[:]); err != nil {
		return
	}

	idx := s.userIdx.Load()
	if idx == nil || len(idx.SSUsers) == 0 {
		return
	}

	saltPrep := prepSSSalt(salt[:cs.saltSize])
	var matchedUser *stats.UserEntry
	var matchedKey []byte
	var decAead cipher.AEAD
	var firstChunkLen int
	var subkey [32]byte
	var zeroNonce [12]byte
	var plainLen [2]byte
	var tested [256]uint64
	markTested := func(uIdx int) {
		if uIdx >= 0 && uIdx < 256*64 {
			tested[uIdx>>6] |= uint64(1) << (uint(uIdx) & 63)
		}
	}
	wasTested := func(uIdx int) bool {
		if uIdx >= 0 && uIdx < 256*64 {
			return (tested[uIdx>>6] & (uint64(1) << (uint(uIdx) & 63))) != 0
		}
		return false
	}
	tryUser := func(uIdx int) bool {
		u := &idx.SSUsers[uIdx]
		saltPrep.hkdfSHA1(u.MasterKey, subkey[:cs.keySize])
		aead, err := cs.makeAEAD(subkey[:cs.keySize])
		if err != nil {
			return false
		}
		if _, err := aead.Open(plainLen[:0], zeroNonce[:], firstLenEnc[:], nil); err != nil {
			return false
		}
		matchedUser = u.User
		matchedKey = u.MasterKey
		decAead = aead
		firstChunkLen = int(binary.BigEndian.Uint16(plainLen[:]))
		return true
	}

	clientIP := relay.ExtractClientIP(conn.RemoteAddr())
	if hintIdx, ok := s.ipHints.Lookup(clientIP); ok && hintIdx < len(idx.SSUsers) {
		markTested(hintIdx)
		tryUser(hintIdx)
	}

	// L1-cached active hot-user ring: crucial when multiple users arrive through a shared exit/relay IP.
	if matchedUser == nil {
		for slot := 0; slot < hotRingSize; slot++ {
			enc := int(idx.HotRing.slots[slot].Load())
			if enc == 0 {
				break
			}
			uIdx := enc - 1
			if uIdx < 0 || uIdx >= len(idx.SSUsers) || wasTested(uIdx) {
				continue
			}
			markTested(uIdx)
			if tryUser(uIdx) {
				s.ipHints.Store(clientIP, uIdx)
				idx.HotRing.Touch(slot)
				break
			}
		}
	}

	if matchedUser == nil {
		i := parallelFind(len(idx.SSUsers), s.ssSearchWorkers(), func(i int) bool {
			if wasTested(i) {
				return false
			}
			var sk [32]byte
			var pl [2]byte
			var zn [12]byte
			saltPrep.hkdfSHA1(idx.SSUsers[i].MasterKey, sk[:cs.keySize])
			aead, err := cs.makeAEAD(sk[:cs.keySize])
			if err != nil {
				return false
			}
			_, err = aead.Open(pl[:0], zn[:], firstLenEnc[:], nil)
			return err == nil
		})
		if i >= 0 && tryUser(i) {
			s.ipHints.Store(clientIP, i)
			idx.HotRing.Promote(i)
		}
	}
	// AEAD spec: payload length is at most 0x3FFF; the top two bits must be zero (reject, don't mask).
	if matchedUser == nil || firstChunkLen <= 0 || firstChunkLen > 0x3FFF {
		if matchedUser == nil {
			s.noteAuthFailure(conn)
		}
		drainProbe(conn)
		return
	}
	if s.replay.CheckAndMark(salt[:cs.saltSize]) {
		drainProbe(conn)
		return
	}

	// Read first encrypted payload chunk (nonce = 1)
	bp := bufpool.Get(bufpool.LargeSize)
	encChunk := (*bp)[:firstChunkLen+16]
	if _, err := io.ReadFull(conn, encChunk); err != nil {
		bufpool.Put(bp)
		return
	}
	var nonce1 [12]byte
	nonce1[0] = 1
	firstPayload, err := decAead.Open(encChunk[:0], nonce1[:], encChunk, nil)
	if err != nil {
		bufpool.Put(bp)
		drainProbe(conn)
		return
	}

	pr := bytes.NewReader(firstPayload)
	destHost, destPort, err := parseSOCKS5Addr(pr)
	if err != nil {
		bufpool.Put(bp)
		return
	}
	var initialData []byte
	if pr.Len() > 0 {
		initialData = make([]byte, pr.Len())
		_, _ = pr.Read(initialData)
	}
	bufpool.Put(bp)
	_ = conn.SetDeadline(time.Time{})

	ssConn := &ssAEADStreamConn{
		Conn:      conn,
		cs:        cs,
		masterKey: matchedKey,
		readAEAD:  decAead,
		readNonce: [12]byte{2}, // nonce 0 used for len, nonce 1 used for payload -> next is 2
	}
	defer ssConn.releasePendingBuf()
	s.connectAndRelay(ssConn, matchedUser, destHost, destPort, initialData)
}

// handleSS2022TCP handles `2022-blake3-aes-128-gcm` & `2022-blake3-aes-256-gcm` including
// V2Board / Xboard Multi-User EIH (`server_key` + user identity header).
func (s *Server) handleSS2022TCP(conn net.Conn) {
	cs := s.ssSpec
	var reqSalt [32]byte
	if _, err := io.ReadFull(conn, reqSalt[:cs.saltSize]); err != nil {
		return
	}

	idx := s.userIdx.Load()
	if idx == nil || len(idx.SSUsers) == 0 {
		return
	}

	var matchedUser *stats.UserEntry
	var sessionKey []byte
	var decAEAD cipher.AEAD

	if len(s.ssPSK) > 0 && s.ssPSKBlk != nil {
		// Multi-User EIH mode: read 16-byte EIH block encrypted with AES-ECB(BLAKE3("shadowsocks 2022 identity subkey", iPSK || salt))
		var eihEnc [16]byte
		if _, err := io.ReadFull(conn, eihEnc[:]); err != nil {
			return
		}
		var mat [64]byte
		n := copy(mat[:], s.ssPSK)
		n += copy(mat[n:], reqSalt[:cs.saltSize])
		var idSubkey [32]byte
		blake3DeriveKey("shadowsocks 2022 identity subkey", mat[:n], idSubkey[:cs.keySize])
		idBlk, err := aes.NewCipher(idSubkey[:cs.keySize])
		if err != nil {
			return
		}
		var eihPlain [16]byte
		idBlk.Decrypt(eihPlain[:], eihEnc[:])
		entry, ok := idx.SSEIHMap[eihPlain]
		if !ok {
			s.noteAuthFailure(conn)
			drainProbe(conn)
			return
		}
		matchedUser = entry.User
		sessionKey = entry.MasterKey

		var subkey [32]byte
		deriveSSSubkey(cs, sessionKey, reqSalt[:cs.saltSize], subkey[:cs.keySize])
		decAEAD, err = cs.makeAEAD(subkey[:cs.keySize])
		if err != nil {
			return
		}
	}

	// Fixed-length request header: 11 bytes plaintext + 16 bytes tag = 27 bytes
	var fixedEnc [27]byte
	if _, err := io.ReadFull(conn, fixedEnc[:]); err != nil {
		return
	}
	var zeroNonce [12]byte
	var fixedPlain [11]byte

	if decAEAD != nil {
		if _, err := decAEAD.Open(fixedPlain[:0], zeroNonce[:], fixedEnc[:], nil); err != nil {
			drainProbe(conn)
			return
		}
	} else {
		var subkey [32]byte
		var tested [256]uint64
		markTested := func(uIdx int) {
			if uIdx >= 0 && uIdx < 256*64 {
				tested[uIdx>>6] |= uint64(1) << (uint(uIdx) & 63)
			}
		}
		wasTested := func(uIdx int) bool {
			if uIdx >= 0 && uIdx < 256*64 {
				return (tested[uIdx>>6] & (uint64(1) << (uint(uIdx) & 63))) != 0
			}
			return false
		}
		tryUser := func(uIdx int) bool {
			u := &idx.SSUsers[uIdx]
			deriveSSSubkey(cs, u.MasterKey, reqSalt[:cs.saltSize], subkey[:cs.keySize])
			aead, err := cs.makeAEAD(subkey[:cs.keySize])
			if err != nil {
				return false
			}
			if _, err := aead.Open(fixedPlain[:0], zeroNonce[:], fixedEnc[:], nil); err != nil {
				return false
			}
			matchedUser = u.User
			sessionKey = u.MasterKey
			decAEAD = aead
			return true
		}

		clientIP := relay.ExtractClientIP(conn.RemoteAddr())
		if hintIdx, ok := s.ipHints.Lookup(clientIP); ok && hintIdx < len(idx.SSUsers) {
			markTested(hintIdx)
			tryUser(hintIdx)
		}
		if matchedUser == nil {
			for slot := 0; slot < hotRingSize; slot++ {
				enc := int(idx.HotRing.slots[slot].Load())
				if enc == 0 {
					break
				}
				uIdx := enc - 1
				if uIdx < 0 || uIdx >= len(idx.SSUsers) || wasTested(uIdx) {
					continue
				}
				markTested(uIdx)
				if tryUser(uIdx) {
					s.ipHints.Store(clientIP, uIdx)
					idx.HotRing.Touch(slot)
					break
				}
			}
		}
		if matchedUser == nil {
			i := parallelFind(len(idx.SSUsers), s.ssSearchWorkers(), func(i int) bool {
				if wasTested(i) {
					return false
				}
				var sk [32]byte
				var fp [11]byte
				var zn [12]byte
				deriveSSSubkey(cs, idx.SSUsers[i].MasterKey, reqSalt[:cs.saltSize], sk[:cs.keySize])
				aead, err := cs.makeAEAD(sk[:cs.keySize])
				if err != nil {
					return false
				}
				_, err = aead.Open(fp[:0], zn[:], fixedEnc[:], nil)
				return err == nil
			})
			if i >= 0 && tryUser(i) {
				s.ipHints.Store(clientIP, i)
				idx.HotRing.Promote(i)
			}
		}
		if matchedUser == nil {
			s.noteAuthFailure(conn)
			drainProbe(conn)
			return
		}
	}

	// Verify SS2022 header type == 0 (client stream) and timestamp within +-30 seconds
	if fixedPlain[0] != 0x00 {
		drainProbe(conn)
		return
	}
	ts := int64(binary.BigEndian.Uint64(fixedPlain[1:9]))
	if math.Abs(float64(time.Now().Unix()-ts)) > 30 {
		drainProbe(conn)
		return
	}
	if s.replay.CheckAndMark(reqSalt[:cs.saltSize]) {
		drainProbe(conn)
		return
	}
	varHdrLen := int(binary.BigEndian.Uint16(fixedPlain[9:11]))
	if varHdrLen <= 0 || varHdrLen > 0xFFFF {
		return
	}

	bp := bufpool.Get(varHdrLen + 16)
	varEnc := (*bp)[:varHdrLen+16]
	if _, err := io.ReadFull(conn, varEnc); err != nil {
		bufpool.Put(bp)
		return
	}
	var nonce1 [12]byte
	nonce1[0] = 1
	varPlain, err := decAEAD.Open(varEnc[:0], nonce1[:], varEnc, nil)
	if err != nil {
		bufpool.Put(bp)
		return
	}

	pr := bytes.NewReader(varPlain)
	destHost, destPort, err := parseSOCKS5Addr(pr)
	if err != nil || pr.Len() < 2 {
		bufpool.Put(bp)
		return
	}
	var padLenBuf [2]byte
	_, _ = io.ReadFull(pr, padLenBuf[:])
	padLen := int(binary.BigEndian.Uint16(padLenBuf[:]))
	if pr.Len() < padLen {
		bufpool.Put(bp)
		return
	}
	if padLen > 0 {
		_, _ = pr.Seek(int64(padLen), io.SeekCurrent)
	}
	var initialData []byte
	if pr.Len() > 0 {
		initialData = make([]byte, pr.Len())
		_, _ = pr.Read(initialData)
	}
	bufpool.Put(bp)
	_ = conn.SetDeadline(time.Time{})

	reqSaltCopy := make([]byte, cs.saltSize)
	copy(reqSaltCopy, reqSalt[:cs.saltSize])

	ssConn := &ssAEADStreamConn{
		Conn:      conn,
		cs:        cs,
		masterKey: sessionKey,
		is2022:    true,
		reqSalt:   reqSaltCopy,
		readAEAD:  decAEAD,
		readNonce: [12]byte{2},
	}
	defer ssConn.releasePendingBuf()
	s.connectAndRelay(ssConn, matchedUser, destHost, destPort, initialData)
}

type ssAEADStreamConn struct {
	net.Conn
	cs        ssCipherSpec
	masterKey []byte
	is2022    bool
	reqSalt   []byte

	readMu          sync.Mutex
	readAEAD        cipher.AEAD
	readNonce       [12]byte
	rxBuf           *[]byte // pooled ciphertext+in-place plaintext slab; released to bufpool whenever drained
	plainOff        int
	plainEnd        int
	rxOff           int
	rxEnd           int
	rxEOF           bool
	pendingChunkLen int // >0 when 18-byte length header was already decrypted and body is pending

	writeMu     sync.Mutex
	writeAEAD   cipher.AEAD
	writeNonce  [12]byte
	writeBroken bool
}

func (c *ssAEADStreamConn) NetConn() net.Conn {
	return c.Conn
}

func (c *ssAEADStreamConn) CanHalfCloseWrite() bool {
	return false
}

func (c *ssAEADStreamConn) releaseRxBufLocked() {
	if c.rxBuf != nil {
		bufpool.Put(c.rxBuf)
		c.rxBuf = nil
	}
	c.plainOff = 0
	c.plainEnd = 0
	c.rxOff = 0
	c.rxEnd = 0
}

func (c *ssAEADStreamConn) releasePendingBuf() {
	c.readMu.Lock()
	c.releaseRxBufLocked()
	c.pendingChunkLen = 0
	c.readMu.Unlock()
}

func (c *ssAEADStreamConn) Close() error {
	err := c.Conn.Close()
	c.releasePendingBuf()
	return err
}

func (c *ssAEADStreamConn) ensureRxBytesLocked(need int) error {
	if c.rxEnd-c.rxOff >= need {
		return nil
	}
	if c.rxEOF {
		if c.rxEnd == c.rxOff && c.pendingChunkLen == 0 {
			c.releaseRxBufLocked()
			return io.EOF
		}
		c.releaseRxBufLocked()
		c.pendingChunkLen = 0
		return io.ErrUnexpectedEOF
	}

	if c.rxBuf == nil {
		want := bufpool.LargeSize
		if need > want {
			want = need
		}
		c.rxBuf = bufpool.Get(want)
		c.rxOff = 0
		c.rxEnd = 0
	} else if cap(*c.rxBuf) < need {
		nb := bufpool.Get(need)
		unread := copy((*nb)[:cap(*nb)], (*c.rxBuf)[c.rxOff:c.rxEnd])
		bufpool.Put(c.rxBuf)
		c.rxBuf = nb
		c.rxOff = 0
		c.rxEnd = unread
	} else if cap(*c.rxBuf)-c.rxOff < need {
		unread := copy((*c.rxBuf)[:cap(*c.rxBuf)], (*c.rxBuf)[c.rxOff:c.rxEnd])
		c.rxOff = 0
		c.rxEnd = unread
	}

	buf := (*c.rxBuf)[:cap(*c.rxBuf)]
	for c.rxEnd-c.rxOff < need {
		n, err := c.Conn.Read(buf[c.rxEnd:])
		c.rxEnd += n
		if errors.Is(err, io.EOF) {
			c.rxEOF = true
			if c.rxEnd-c.rxOff >= need {
				return nil
			}
			if c.rxEnd == c.rxOff && c.pendingChunkLen == 0 {
				c.releaseRxBufLocked()
				return io.EOF
			}
			c.releaseRxBufLocked()
			c.pendingChunkLen = 0
			return io.ErrUnexpectedEOF
		}
		if c.rxEnd-c.rxOff >= need {
			return nil
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if c.rxEnd == c.rxOff && c.pendingChunkLen == 0 {
					c.releaseRxBufLocked()
				}
				return err
			}
			c.releaseRxBufLocked()
			c.pendingChunkLen = 0
			return err
		}
		if n == 0 {
			c.releaseRxBufLocked()
			c.pendingChunkLen = 0
			return io.ErrNoProgress
		}
	}
	return nil
}

func (c *ssAEADStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.plainOff < c.plainEnd && c.rxBuf != nil {
		n := copy(p, (*c.rxBuf)[c.plainOff:c.plainEnd])
		c.plainOff += n
		if c.plainOff >= c.plainEnd {
			c.plainOff = 0
			c.plainEnd = 0
			if c.rxOff == c.rxEnd && c.pendingChunkLen == 0 {
				c.releaseRxBufLocked()
			}
		}
		return n, nil
	}

	// Preserve both the 18-byte length header AND partial chunk body across short timeouts
	// (e.g. 150ms SNI peek) without overwriting caller-set deadlines, while coalescing
	// header + body into a single read(2) syscall via a pooled read-ahead buffer.
	if c.pendingChunkLen == 0 {
		if err := c.ensureRxBytesLocked(18); err != nil {
			return 0, err
		}
		hdr := (*c.rxBuf)[c.rxOff : c.rxOff+18]
		var lenPlain [2]byte
		if _, err := c.readAEAD.Open(lenPlain[:0], c.readNonce[:], hdr, nil); err != nil {
			c.releaseRxBufLocked()
			return 0, err
		}
		c.rxOff += 18
		incNonce(&c.readNonce)

		chunkLen := int(binary.BigEndian.Uint16(lenPlain[:]))
		if !c.is2022 && chunkLen > 0x3FFF {
			// Top two bits must be zero for classic AEAD: treat as a corrupted stream.
			c.releaseRxBufLocked()
			return 0, errors.New("shadowsocks: invalid AEAD chunk length")
		}
		if chunkLen == 0 {
			c.releaseRxBufLocked()
			return 0, io.EOF
		}
		c.pendingChunkLen = chunkLen
	}

	needBody := c.pendingChunkLen + 16
	if err := c.ensureRxBytesLocked(needBody); err != nil {
		return 0, err
	}
	plainStart := c.rxOff
	enc := (*c.rxBuf)[plainStart : plainStart+needBody]
	c.rxOff += needBody
	c.pendingChunkLen = 0

	plain, err := c.readAEAD.Open(enc[:0], c.readNonce[:], enc, nil)
	if err != nil {
		c.releaseRxBufLocked()
		return 0, err
	}
	incNonce(&c.readNonce)

	n := copy(p, plain)
	if n < len(plain) {
		c.plainOff = plainStart + n
		c.plainEnd = plainStart + len(plain)
	} else if c.rxOff == c.rxEnd {
		c.releaseRxBufLocked()
	}
	return n, nil
}

func (c *ssAEADStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeBroken {
		return 0, errors.New("shadowsocks: write stream desynchronized after partial write")
	}

	maxChunk := 0x3FFF
	if c.is2022 {
		maxChunk = 0xFFFF
	}

	totalWritten := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		p = p[len(chunk):]

		aead := c.writeAEAD
		var srvSalt [32]byte
		saltLen := 0
		if aead == nil {
			saltLen = c.cs.saltSize
			if _, err := rand.Read(srvSalt[:saltLen]); err != nil {
				return totalWritten, err
			}
			var subkey [32]byte
			deriveSSSubkey(c.cs, c.masterKey, srvSalt[:saltLen], subkey[:c.cs.keySize])
			var err error
			aead, err = c.cs.makeAEAD(subkey[:c.cs.keySize])
			if err != nil {
				return totalWritten, err
			}
			if c.is2022 {
				// SS2022 response: ServerSalt + AEAD(Type=1 | TS(8) | ReqSalt | uint16(len(chunk))) + AEAD(chunk)
				// Total max frame is 32 + 43 + 16 + 65535 + 16 = 65642 B <= bufpool.MaxFrameSize (65792 B).
				var hdrArr [64]byte
				hdrLen := 1 + 8 + len(c.reqSalt) + 2
				var hdrPlain []byte
				if hdrLen <= len(hdrArr) {
					hdrPlain = hdrArr[:hdrLen]
				} else {
					hdrPlain = make([]byte, hdrLen)
				}
				hdrPlain[0] = 0x01
				binary.BigEndian.PutUint64(hdrPlain[1:9], uint64(time.Now().Unix()))
				copy(hdrPlain[9:], c.reqSalt)
				binary.BigEndian.PutUint16(hdrPlain[9+len(c.reqSalt):], uint16(len(chunk)))

				var initNonce [12]byte
				bp := bufpool.Get(saltLen + hdrLen + 16 + len(chunk) + 16)
				out := (*bp)[:0]
				out = append(out, srvSalt[:saltLen]...)
				out = aead.Seal(out, initNonce[:], hdrPlain, nil)
				incNonce(&initNonce)
				out = aead.Seal(out, initNonce[:], chunk, nil)
				incNonce(&initNonce)

				nw, err := c.Conn.Write(out)
				outLen := len(out)
				bufpool.Put(bp)
				if nw == 0 && err != nil {
					return totalWritten, err
				}
				c.writeAEAD = aead
				c.writeNonce = initNonce
				if nw < outLen {
					c.writeBroken = true
					if err == nil {
						err = io.ErrShortWrite
					}
					return totalWritten, err
				}
				if err != nil {
					return totalWritten, err
				}
				totalWritten += len(chunk)
				continue
			}
		}

		// Coalesce server salt (on first write) + encrypted length + encrypted chunk into a single
		// write syscall so relays never see a standalone 32-byte salt packet.
		nextNonce := c.writeNonce
		bp := bufpool.Get(saltLen + 2 + 16 + len(chunk) + 16)
		out := (*bp)[:0]
		if saltLen > 0 {
			out = append(out, srvSalt[:saltLen]...)
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(chunk)))
		out = aead.Seal(out, nextNonce[:], lb[:], nil)
		incNonce(&nextNonce)
		out = aead.Seal(out, nextNonce[:], chunk, nil)
		incNonce(&nextNonce)

		nw, err := c.Conn.Write(out)
		bufpool.Put(bp)
		if nw == 0 && err != nil {
			// Nothing hit the wire: keep writeAEAD and writeNonce intact.
			return totalWritten, err
		}
		c.writeAEAD = aead
		c.writeNonce = nextNonce
		if nw < len(out) {
			c.writeBroken = true
			if err == nil {
				err = io.ErrShortWrite
			}
			return totalWritten, err
		}
		if err != nil {
			return totalWritten, err
		}
		totalWritten += len(chunk)
	}
	return totalWritten, nil
}

func incNonce(n *[12]byte) {
	for i := 0; i < 12; i++ {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

type ssUDPSession struct {
	natConn   net.PacketConn
	user      *stats.UserEntry
	sessID    uint64
	masterKey []byte
	lastSeen  atomic.Int64
}

type ssUDPKey struct {
	clientAddr string
	routeKey   string
}

func (s *Server) serveShadowsocksUDP(pc net.PacketConn) {
	defer s.wg.Done()
	cs := s.ssSpec
	if cs.is2022 {
		s.serveSS2022UDP(pc)
		return
	}

	var natMu sync.Mutex
	sessions := make(map[ssUDPKey]*ssUDPSession)
	asyncSem := make(chan struct{}, 32)
	var workerWG sync.WaitGroup

	defer func() {
		workerWG.Wait()
		natMu.Lock()
		for _, sess := range sessions {
			_ = sess.natConn.Close()
		}
		sessions = nil
		natMu.Unlock()
	}()

	bp := bufpool.Get(bufpool.MaxUDPSize)
	buf := *bp
	defer bufpool.Put(bp)

	plainBp := bufpool.Get(bufpool.MaxUDPSize)
	plainBuf := *plainBp
	defer bufpool.Put(plainBp)

	var zeroNonce [12]byte

	dispatchUDP := func(clientAddr net.Addr, clientIP netip.Addr, matchedUser *stats.UserEntry, matchedKey []byte, host string, port uint16, payload []byte) {
		route := s.aclEng.Load().DecideForNode(s.cfg.NodeID, host, port, "", "")
		if route.Action == acl.ActionBlock {
			return
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
		dstUDP, err := relay.ResolveUDPTargetForRoute(rctx, host, port, route, s.dnsRes)
		if err != nil {
			rcancel()
			return
		}
		isIPv6 := dstUDP.IP.To4() == nil
		key := ssUDPKey{clientAddr: clientAddr.String(), routeKey: udpRouteKey(route, isIPv6)}

		natMu.Lock()
		if sessions == nil {
			natMu.Unlock()
			rcancel()
			return
		}
		sess, exists := sessions[key]
		// Prevent CGNAT / credential-rotation session hijacking across different users!
		if exists && (sess.user != matchedUser || !bytes.Equal(sess.masterKey, matchedKey)) {
			delete(sessions, key)
			_ = sess.natConn.Close()
			exists = false
			sess = nil
		}
		if exists {
			sess.lastSeen.Store(time.Now().UnixNano())
			natMu.Unlock()
			rcancel()
		} else {
			if len(sessions) >= 2048 {
				natMu.Unlock()
				rcancel()
				return
			}
			natMu.Unlock()

			// Dial UDP outbound and acquire Redis-backed UDP session OUTSIDE natMu so
			// slow SOCKS5 dials or Redis latency never stall other Shadowsocks UDP users.
			natPC, lerr := relay.DialUDPForRoute(rctx, route, isIPv6, s.dnsRes)
			rcancel()
			if lerr != nil {
				return
			}
			sessID, aerr := matchedUser.AcquireUDPSession(clientIP, s.tracker.IPTTLSeconds(), s.tracker.RedisLimiter(), natPC)
			if aerr != nil {
				_ = natPC.Close()
				return
			}

			natMu.Lock()
			if sessions == nil {
				natMu.Unlock()
				_ = natPC.Close()
				matchedUser.ReleaseUDPSession(sessID)
				return
			}
			if existing, ok := sessions[key]; ok && existing.user == matchedUser && bytes.Equal(existing.masterKey, matchedKey) {
				existing.lastSeen.Store(time.Now().UnixNano())
				sess = existing
				natMu.Unlock()
				_ = natPC.Close()
				matchedUser.ReleaseUDPSession(sessID)
			} else {
				if existing != nil {
					delete(sessions, key)
					_ = existing.natConn.Close()
				}
				sess = &ssUDPSession{
					natConn:   natPC,
					user:      matchedUser,
					sessID:    sessID,
					masterKey: matchedKey,
				}
				sess.lastSeen.Store(time.Now().UnixNano())
				sessions[key] = sess
				natMu.Unlock()
				go s.pipeSSUDPReply(pc, clientAddr, sess, &natMu, sessions, key)
			}
		}

		if ul := matchedUser.EffectiveLimiter(); ul != nil {
			ul.Wait(len(payload))
		}
		s.tracker.NodeLimiter.Wait(len(payload))
		matchedUser.AddUpload(int64(len(payload)))
		if matchedUser.IsDisabled() {
			return
		}
		_, _ = sess.natConn.WriteTo(payload, dstUDP)
	}

	forwardDecryptedUDP := func(clientAddr net.Addr, clientIP netip.Addr, matchedUser *stats.UserEntry, matchedKey []byte, salt, plain []byte, inline bool) {
		if matchedUser == nil || matchedUser.IsDisabled() {
			return
		}
		// Reject replayed Shadowsocks UDP packets so attackers cannot amplify traffic or drain user quota!
		if s.replay.CheckAndMark(salt) {
			return
		}
		pr := bytes.NewReader(plain)
		host, port, err := parseSOCKS5Addr(pr)
		if err != nil || pr.Len() == 0 {
			return
		}
		payload := plain[len(plain)-pr.Len():]
		if !inline {
			dispatchUDP(clientAddr, clientIP, matchedUser, matchedKey, host, port, payload)
			return
		}

		// Fast inline path when destination is already an IP literal and matching NAT session exists;
		// offload domain resolution / new session setup to bounded worker pool so slow DNS never stalls other users!
		if ipAddr, isIP := netip.ParseAddr(host); isIP == nil && matchedUser.EffectiveLimiter() == nil && s.tracker.NodeLimiter.IsUnlimited() {
			fastRoute := s.aclEng.Load().DecideForNode(s.cfg.NodeID, host, port, "", "")
			if fastRoute.Action == acl.ActionBlock {
				return
			}
			fastKey := ssUDPKey{clientAddr: clientAddr.String(), routeKey: udpRouteKey(fastRoute, ipAddr.Unmap().Is6())}
			natMu.Lock()
			_, hasSess := sessions[fastKey]
			natMu.Unlock()
			if hasSess {
				dispatchUDP(clientAddr, clientIP, matchedUser, matchedKey, host, port, payload)
				return
			}
		}

		payCopy := make([]byte, len(payload))
		copy(payCopy, payload)
		select {
		case asyncSem <- struct{}{}:
			workerWG.Add(1)
			go func(ca net.Addr, cip netip.Addr, u *stats.UserEntry, mk []byte, h string, p uint16, data []byte) {
				defer func() {
					<-asyncSem
					workerWG.Done()
				}()
				dispatchUDP(ca, cip, u, mk, h, p, data)
			}(clientAddr, clientIP, matchedUser, matchedKey, host, port, payCopy)
		default:
		}
	}

	for {
		n, clientAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n <= cs.saltSize+16+4 {
			continue
		}
		clientIP := relay.ExtractClientIP(clientAddr)
		if s.isBannedIP(clientIP) {
			continue
		}
		idx := s.userIdx.Load()
		if idx == nil || len(idx.SSUsers) == 0 {
			continue
		}

		salt := buf[:cs.saltSize]
		ct := buf[cs.saltSize:n]
		saltPrep := prepSSSalt(salt)

		var matchedUser *stats.UserEntry
		var matchedKey []byte
		var plain []byte
		var subkey [32]byte
		hintTested := -1
		var inlineHot [udpInlineHotSlots]int
		inlineHotN := 0

		wasInlineTested := func(uIdx int) bool {
			if uIdx == hintTested {
				return true
			}
			for k := 0; k < inlineHotN; k++ {
				if inlineHot[k] == uIdx {
					return true
				}
			}
			return false
		}
		tryUDPUser := func(uIdx int, dstPlain []byte) ([]byte, bool) {
			u := &idx.SSUsers[uIdx]
			saltPrep.hkdfSHA1(u.MasterKey, subkey[:cs.keySize])
			aead, err := cs.makeAEAD(subkey[:cs.keySize])
			if err != nil {
				return nil, false
			}
			dec, err := aead.Open(dstPlain[:0], zeroNonce[:], ct, nil)
			if err != nil {
				return nil, false
			}
			matchedUser = u.User
			matchedKey = u.MasterKey
			return dec, true
		}

		// 1. O(1) IP->User hint check (1 AEAD op for repeat active clients).
		if hintIdx, ok := s.ipHints.Lookup(clientIP); ok && hintIdx < len(idx.SSUsers) {
			hintTested = hintIdx
			if dec, ok := tryUDPUser(hintIdx, plainBuf); ok {
				plain = dec
			}
		}
		// 2. Top L1 HotRing slots only (bounded to udpInlineHotSlots=8 so garbage floods never stall ReadFrom).
		if matchedUser == nil {
			for slot := 0; slot < udpInlineHotSlots; slot++ {
				enc := int(idx.HotRing.slots[slot].Load())
				if enc == 0 {
					break
				}
				uIdx := enc - 1
				if uIdx < 0 || uIdx >= len(idx.SSUsers) || wasInlineTested(uIdx) {
					continue
				}
				inlineHot[inlineHotN] = uIdx
				inlineHotN++
				if dec, ok := tryUDPUser(uIdx, plainBuf); ok {
					plain = dec
					s.ipHints.Store(clientIP, uIdx)
					idx.HotRing.Touch(slot)
					break
				}
			}
		}
		if matchedUser != nil {
			forwardDecryptedUDP(clientAddr, clientIP, matchedUser, matchedKey, salt, plain, true)
			continue
		}

		// 3. Tiny user tables (<= udpInlineHotSlots): finish the remaining handful inline without spawning.
		if len(idx.SSUsers) <= udpInlineHotSlots {
			for i := range idx.SSUsers {
				if wasInlineTested(i) {
					continue
				}
				if dec, ok := tryUDPUser(i, plainBuf); ok {
					plain = dec
					s.ipHints.Store(clientIP, i)
					idx.HotRing.Promote(i)
					break
				}
			}
			if matchedUser == nil {
				s.noteAuthFailureIP(clientIP)
				continue
			}
			forwardDecryptedUDP(clientAddr, clientIP, matchedUser, matchedKey, salt, plain, true)
			continue
		}

		// 4. Cold multi-user scan: offload to bounded rate-limited worker pool so spoofed/garbage UDP floods
		// never block pc.ReadFrom or drop active users' packets from the kernel socket receive buffer.
		if !s.udpColdScan.Acquire() {
			s.noteAuthFailureIP(clientIP)
			continue
		}
		pktBp := bufpool.Get(n)
		pktCopy := (*pktBp)[:n]
		copy(pktCopy, buf[:n])
		testedHint := hintTested
		testedHot := inlineHot
		testedHotN := inlineHotN
		snapIdx := idx
		sp := saltPrep

		workerWG.Add(1)
		go func(ca net.Addr, cip netip.Addr, rawPkt []byte, rawBp *[]byte) {
			matched := false
			defer func() {
				bufpool.Put(rawBp)
				s.udpColdScan.Release(matched)
				workerWG.Done()
			}()

			wPlainBp := bufpool.Get(len(rawPkt))
			defer bufpool.Put(wPlainBp)
			wPlainBuf := *wPlainBp

			wSalt := rawPkt[:cs.saltSize]
			wCT := rawPkt[cs.saltSize:]

			var tested [256]uint64
			markT := func(uIdx int) {
				if uIdx >= 0 && uIdx < 256*64 {
					tested[uIdx>>6] |= uint64(1) << (uint(uIdx) & 63)
				}
			}
			wasT := func(uIdx int) bool {
				if uIdx >= 0 && uIdx < 256*64 {
					return (tested[uIdx>>6] & (uint64(1) << (uint(uIdx) & 63))) != 0
				}
				return false
			}
			if testedHint >= 0 {
				markT(testedHint)
			}
			for k := 0; k < testedHotN; k++ {
				markT(testedHot[k])
			}

			var sk [32]byte
			var zn [12]byte
			var wUser *stats.UserEntry
			var wKey []byte
			var wDec []byte

			tryCold := func(uIdx int) bool {
				u := &snapIdx.SSUsers[uIdx]
				sp.hkdfSHA1(u.MasterKey, sk[:cs.keySize])
				aead, err := cs.makeAEAD(sk[:cs.keySize])
				if err != nil {
					return false
				}
				dec, err := aead.Open(wPlainBuf[:0], zn[:], wCT, nil)
				if err != nil {
					return false
				}
				wUser = u.User
				wKey = u.MasterKey
				wDec = dec
				return true
			}

			for slot := udpInlineHotSlots; slot < hotRingSize; slot++ {
				enc := int(snapIdx.HotRing.slots[slot].Load())
				if enc == 0 {
					break
				}
				uIdx := enc - 1
				if uIdx < 0 || uIdx >= len(snapIdx.SSUsers) || wasT(uIdx) {
					continue
				}
				markT(uIdx)
				if tryCold(uIdx) {
					matched = true
					s.ipHints.Store(cip, uIdx)
					snapIdx.HotRing.Touch(slot)
					break
				}
			}
			if !matched {
				workers := min(s.ssSearchWorkers(), 2)
				// Authenticate against the first 32 bytes (or full packet when small) in parallelFind?
				// AEAD tag covers the entire UDP datagram, so parallelFind tests full wCT into a local scratch slice
				// only when workers > 1; for workers == 1 it runs directly into wPlainBuf with zero extra work!
				if workers <= 1 {
					for i := range snapIdx.SSUsers {
						if wasT(i) {
							continue
						}
						if tryCold(i) {
							matched = true
							s.ipHints.Store(cip, i)
							snapIdx.HotRing.Promote(i)
							break
						}
					}
				} else {
					found := parallelFind(len(snapIdx.SSUsers), workers, func(i int) bool {
						if wasT(i) {
							return false
						}
						var lsk [32]byte
						var lzn [12]byte
						sp.hkdfSHA1(snapIdx.SSUsers[i].MasterKey, lsk[:cs.keySize])
						aead, err := cs.makeAEAD(lsk[:cs.keySize])
						if err != nil {
							return false
						}
						lbp := bufpool.Get(len(wCT))
						_, oerr := aead.Open((*lbp)[:0], lzn[:], wCT, nil)
						bufpool.Put(lbp)
						return oerr == nil
					})
					if found >= 0 && tryCold(found) {
						matched = true
						s.ipHints.Store(cip, found)
						snapIdx.HotRing.Promote(found)
					}
				}
			}
			if !matched {
				s.noteAuthFailureIP(cip)
				return
			}
			forwardDecryptedUDP(ca, cip, wUser, wKey, wSalt, wDec, false)
		}(clientAddr, clientIP, pktCopy, pktBp)
	}
}

func (s *Server) pipeSSUDPReply(
	mainPC net.PacketConn,
	clientAddr net.Addr,
	sess *ssUDPSession,
	natMu *sync.Mutex,
	sessions map[ssUDPKey]*ssUDPSession,
	key ssUDPKey,
) {
	defer func() {
		_ = sess.natConn.Close()
		if sess.user != nil {
			sess.user.ReleaseUDPSession(sess.sessID)
		}
		natMu.Lock()
		if sessions != nil && sessions[key] == sess {
			delete(sessions, key)
		}
		natMu.Unlock()
	}()

	idle := s.udpIdleDur(10*time.Second, 60*time.Second)
	cs := s.ssSpec
	var zeroNonce [12]byte

	nextWait := idle
	var fastTimeouts int
	for {
		if sess.user.IsDisabled() {
			return
		}
		_ = sess.natConn.SetReadDeadline(time.Now().Add(nextWait))
		readStart := time.Now()
		n, raddr, rbuf, bp, err := relay.ReadPacketZeroIdle(sess.natConn)
		if err != nil {
			if isNetTimeoutErr(err) && !sess.user.IsDisabled() {
				if isFastTimeout(time.Since(readStart), nextWait) {
					fastTimeouts++
					if fastTimeouts >= 2 {
						return
					}
				} else {
					fastTimeouts = 0
				}
				if rem, ok := remainingIdleWait(&sess.lastSeen, idle); ok {
					nextWait = rem
					continue
				}
			}
			return
		}
		fastTimeouts = 0
		nextWait = idle
		ua, ok := raddr.(*net.UDPAddr)
		if !ok {
			bufpool.Put(bp)
			continue
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		if ul := sess.user.EffectiveLimiter(); ul != nil {
			ul.Wait(n)
		}
		s.tracker.NodeLimiter.Wait(n)
		sess.user.AddDownload(int64(n))

		// Build SOCKS5Addr + payload (guard nil/invalid IP from unexpected raddr types)
		if ua.IP == nil {
			bufpool.Put(bp)
			continue
		}
		ip4 := ua.IP.To4()
		ip16 := ua.IP.To16()
		if ip4 == nil && ip16 == nil {
			bufpool.Put(bp)
			continue
		}
		plainBp := bufpool.Get(22 + n)
		plain := (*plainBp)[:0]
		if ip4 != nil {
			plain = append(plain, 0x01)
			plain = append(plain, ip4...)
		} else {
			plain = append(plain, 0x04)
			plain = append(plain, ip16...)
		}
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(ua.Port))
		plain = append(plain, pb[:]...)
		plain = append(plain, rbuf[:n]...)
		bufpool.Put(bp)

		outBp := bufpool.Get(cs.saltSize + len(plain) + 16)
		out := (*outBp)[:cs.saltSize]
		_, _ = rand.Read(out)
		var subkey [32]byte
		deriveSSSubkey(cs, sess.masterKey, out, subkey[:cs.keySize])
		aead, err := cs.makeAEAD(subkey[:cs.keySize])
		if err != nil {
			bufpool.Put(plainBp)
			bufpool.Put(outBp)
			return
		}
		out = aead.Seal(out, zeroNonce[:], plain, nil)
		bufpool.Put(plainBp)
		_, _ = mainPC.WriteTo(out, clientAddr)
		bufpool.Put(outBp)
	}
}

var _ = errors.New
