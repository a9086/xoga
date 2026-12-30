package bufpool

import "testing"

func TestPoolTiersCoverUpload4KAndSS2022FullFrames(t *testing.T) {
	if UploadSize != 4*1024 {
		t.Fatalf("expected UploadSize=4096 (4 KiB), got %d", UploadSize)
	}
	// SS-2022 max response frame: 32B salt + 43B header + 16B tag + 65535B chunk + 16B tag = 65642B.
	const ss2022MaxFrame = 32 + 43 + 16 + 0xFFFF + 16
	if MaxFrameSize < ss2022MaxFrame {
		t.Fatalf("MaxFrameSize=%d is smaller than SS-2022 max frame %d", MaxFrameSize, ss2022MaxFrame)
	}

	for _, need := range []int{UploadSize, MediumSize, LargeSize, MaxUDPSize, ss2022MaxFrame, MaxFrameSize} {
		bp := Get(need)
		if bp == nil || len(*bp) != need {
			t.Fatalf("Get(%d) returned invalid slice len=%d", need, len(*bp))
		}
		Put(bp)
	}

	// Verify 65642-byte SS-2022 full frame hits udpPool with 0 heap allocations on reuse.
	allocs := testing.AllocsPerRun(100, func() {
		bp := Get(ss2022MaxFrame)
		(*bp)[0] = 1
		(*bp)[ss2022MaxFrame-1] = 2
		Put(bp)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 heap allocs per pooled 65642B frame, got %.2f", allocs)
	}
}
