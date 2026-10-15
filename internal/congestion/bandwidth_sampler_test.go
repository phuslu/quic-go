package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

func TestConnectionStatesRingBuffer(t *testing.T) {
	var s ConnectionStates
	sampler := &BandwidthSampler{}
	now := monotime.Now()

	if !s.Insert(5, now, 100, sampler) {
		t.Fatal("insert failed")
	}
	if s.Insert(5, now, 100, sampler) || s.Insert(4, now, 100, sampler) {
		t.Fatal("expected duplicate / old insert to fail")
	}
	// insert with a gap
	if !s.Insert(8, now, 200, sampler) {
		t.Fatal("insert failed")
	}
	if s.Get(6) != nil || s.Get(7) != nil || s.Get(9) != nil {
		t.Fatal("gap entries must be absent")
	}
	if st := s.Get(8); st == nil || st.size != 200 {
		t.Fatal("wrong entry")
	}
	// out of order removal
	if st, ok := s.Remove(8); !ok || st.size != 200 {
		t.Fatal("remove failed")
	}
	if _, ok := s.Remove(8); ok {
		t.Fatal("double remove")
	}
	if _, ok := s.Remove(5); !ok || s.length != 0 {
		t.Fatal("expected empty queue")
	}

	// wrap around and grow while keeping the oldest packet outstanding
	for pn := protocol.PacketNumber(10); pn < 1010; pn++ {
		if !s.Insert(pn, now, protocol.ByteCount(pn), sampler) {
			t.Fatal("insert failed")
		}
		if pn >= 20 && pn%3 != 0 {
			if _, ok := s.Remove(pn - 9); !ok && (pn-9)%3 != 0 {
				t.Fatalf("remove %d failed", pn-9)
			}
		}
	}
	if s.firstPacket != 10 {
		t.Fatalf("first packet: %d", s.firstPacket)
	}
	for pn := protocol.PacketNumber(10); pn < 1010; pn++ {
		if st := s.Get(pn); st != nil && st.size != protocol.ByteCount(pn) {
			t.Fatalf("corrupted entry %d", pn)
		}
	}
	if _, ok := s.Remove(10); !ok || s.firstPacket <= 10 {
		t.Fatal("front not advanced")
	}
}

func TestConnectionStatesEmptyReinsertAndGaps(t *testing.T) {
	var s ConnectionStates
	sampler := &BandwidthSampler{}
	now := monotime.Now()

	// Warm up the backing slice, then drain to empty and re-insert via length == 0 fast path.
	if !s.Insert(0, now, 1200, sampler) {
		t.Fatal("insert pn 0 failed")
	}
	if _, ok := s.Remove(0); !ok || s.length != 0 || s.head != 0 || len(s.entries) == 0 {
		t.Fatalf("unexpected state after draining: length=%d head=%d cap=%d", s.length, s.head, len(s.entries))
	}
	if s.Insert(protocol.InvalidPacketNumber, now, 1200, sampler) {
		t.Fatal("InvalidPacketNumber must be rejected on empty fast path")
	}
	if !s.Insert(0, now, 1200, sampler) {
		t.Fatal("re-insert pn 0 on empty fast path failed")
	}
	if !s.Insert(1, now, 1300, sampler) {
		t.Fatal("sequential insert pn 1 failed")
	}
	// RemoveBefore drains completely, then re-insert at a higher packet number.
	s.RemoveBefore(10)
	if s.length != 0 || s.numPresent != 0 || s.head != 0 {
		t.Fatalf("expected empty queue after RemoveBefore, got len=%d present=%d head=%d", s.length, s.numPresent, s.head)
	}
	// Exercise wraparound right across len(entries) boundary, leaving gaps then advancing front.
	base := protocol.PacketNumber(100)
	for i := range 200 {
		pn := base + protocol.PacketNumber(i)
		if !s.Insert(pn, now, protocol.ByteCount(1000+i), sampler) {
			t.Fatalf("insert %d failed", pn)
		}
		if i%2 == 1 {
			if st, ok := s.Remove(pn - 1); !ok || st.size != protocol.ByteCount(1000+i-1) {
				t.Fatalf("remove %d failed", pn-1)
			}
			if st, ok := s.Remove(pn); !ok || st.size != protocol.ByteCount(1000+i) {
				t.Fatalf("remove %d failed", pn)
			}
		}
	}
	if s.length != 0 || s.numPresent != 0 {
		t.Fatalf("expected empty queue, got len=%d present=%d", s.length, s.numPresent)
	}
}

func TestBandwidthSamplerCrossMultiplyEquivalence(t *testing.T) {
	// Verify that single-division cross-multiplication matches computing both
	// sendRate and ackRate across both 32-bit and >32-bit byte/duration values.
	for _, tc := range []struct {
		name      string
		sendBytes protocol.ByteCount
		sendDelta time.Duration
		ackBytes  protocol.ByteCount
		ackDelta  time.Duration
	}{
		{name: "send slower", sendBytes: 1200, sendDelta: 2 * time.Millisecond, ackBytes: 2400, ackDelta: 2 * time.Millisecond},
		{name: "ack slower", sendBytes: 3600, sendDelta: 2 * time.Millisecond, ackBytes: 1200, ackDelta: 3 * time.Millisecond},
		{name: "equal rates", sendBytes: 1200, sendDelta: time.Millisecond, ackBytes: 2400, ackDelta: 2 * time.Millisecond},
		{name: "large duration > 1<<32 ns", sendBytes: 10000, sendDelta: 5 * time.Second, ackBytes: 20000, ackDelta: 9 * time.Second},
		{name: "large bytes > 1<<32", sendBytes: 5_000_000_000, sendDelta: 10 * time.Second, ackBytes: 4_000_000_000, ackDelta: 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewBandwidthSampler()
			t0 := monotime.Time(time.Second)
			// Seed lastAcked state via packet 1.
			s.OnPacketSent(t0, 1, 1200, 0, true)
			var sample BandwidthSample
			if !s.OnPacketAcked(t0.Add(time.Millisecond), 1, &sample) {
				t.Fatal("ack 1 failed")
			}
			// Send packet 2 at t0 + sendDelta with totalBytesSent increased by sendBytes.
			s.totalBytesSent += tc.sendBytes - 1200
			tSend2 := t0.Add(tc.sendDelta)
			s.OnPacketSent(tSend2, 2, 1200, 1200, true)
			// Adjust totalBytesAcked so ackBytes on ack of packet 2 equals tc.ackBytes.
			s.totalBytesAcked += tc.ackBytes - 1200
			tAck2 := t0.Add(time.Millisecond).Add(tc.ackDelta)
			if !s.OnPacketAcked(tAck2, 2, &sample) {
				t.Fatal("ack 2 failed")
			}
			expected := minBandwidth(
				bandwidthFromDelta(tc.sendBytes, tc.sendDelta),
				bandwidthFromDelta(tc.ackBytes, tc.ackDelta),
			)
			if sample.bandwidth != expected {
				t.Fatalf("got %d, want %d", sample.bandwidth, expected)
			}
		})
	}
}
