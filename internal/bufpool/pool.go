package bufpool

import "sync"

const (
	SmallSize    = 2 * 1024      // 2 KiB: protocol handshakes, SNI/HTTP peeking, DNS packets
	UploadSize   = 4 * 1024      // 4 KiB: client->remote upload relay buffer (saves 75% RAM across idle/active streams)
	MediumSize   = 16 * 1024     // 16 KiB: AEAD/TLS/VMess/Shadowsocks chunk relay buffer
	LargeSize    = 32 * 1024     // 32 KiB: high-bandwidth raw TCP & coalesced read-ahead buffer
	MaxUDPSize   = 64 * 1024     // 64 KiB: max UDP datagram buffer
	MaxFrameSize = 64*1024 + 256 // 64.25 KiB: full 65535B SS-2022/VMess frame + salt/hdr/AEAD tag/WS headroom
)

var (
	smallPool = sync.Pool{
		New: func() any {
			b := make([]byte, SmallSize)
			return &b
		},
	}
	uploadPool = sync.Pool{
		New: func() any {
			b := make([]byte, UploadSize)
			return &b
		},
	}
	mediumPool = sync.Pool{
		New: func() any {
			b := make([]byte, MediumSize)
			return &b
		},
	}
	largePool = sync.Pool{
		New: func() any {
			b := make([]byte, LargeSize)
			return &b
		},
	}
	udpPool = sync.Pool{
		New: func() any {
			b := make([]byte, MaxFrameSize)
			return &b
		},
	}
)

// Get returns a pointer to a pooled byte slice of at least size bytes.
// Storing *[]byte in sync.Pool avoids interface header boxing allocations on Put.
func Get(size int) *[]byte {
	switch {
	case size <= SmallSize:
		bp := smallPool.Get().(*[]byte)
		*bp = (*bp)[:size]
		return bp
	case size <= UploadSize:
		bp := uploadPool.Get().(*[]byte)
		*bp = (*bp)[:size]
		return bp
	case size <= MediumSize:
		bp := mediumPool.Get().(*[]byte)
		*bp = (*bp)[:size]
		return bp
	case size <= LargeSize:
		bp := largePool.Get().(*[]byte)
		*bp = (*bp)[:size]
		return bp
	case size <= MaxFrameSize:
		bp := udpPool.Get().(*[]byte)
		*bp = (*bp)[:size]
		return bp
	default:
		b := make([]byte, size)
		return &b
	}
}

// Put returns a pooled slice pointer back to its matching slab class.
func Put(bp *[]byte) {
	if bp == nil {
		return
	}
	c := cap(*bp)
	switch c {
	case SmallSize:
		*bp = (*bp)[:SmallSize]
		smallPool.Put(bp)
	case UploadSize:
		*bp = (*bp)[:UploadSize]
		uploadPool.Put(bp)
	case MediumSize:
		*bp = (*bp)[:MediumSize]
		mediumPool.Put(bp)
	case LargeSize:
		*bp = (*bp)[:LargeSize]
		largePool.Put(bp)
	case MaxFrameSize:
		*bp = (*bp)[:MaxFrameSize]
		udpPool.Put(bp)
	}
}
