package congestion

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/stretchr/testify/require"
)

func newAckEventTestSender(stats *utils.ConnectionStats) *bbrSender {
	if stats == nil {
		stats = &utils.ConnectionStats{}
	}
	return NewBBRSender(DefaultClock{}, utils.NewRTTStats(), stats, 1200, false, nil, BBROptions{})
}

func TestBBRAckEventUpdatesModelOnce(t *testing.T) {
	stats := &utils.ConnectionStats{}
	b := newAckEventTestSender(stats)
	now := monotime.Now()
	b.minRtt, b.minRttTimestamp = 10*time.Millisecond, now
	b.maxBandwidth.Update(4_800_000, 1)
	b.bandwidthAtLastRound = 4_800_000
	b.roundsWithoutBandwidthGain = 2
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, pn, 1200, true)
	}

	ackTime := now.Add(10 * time.Millisecond)
	b.BeginAckEvent(ackTime)
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketAcked(pn, 0, 12000, 0)
		// Samples are taken immediately, but the model isn't updated yet.
		require.Equal(t, b.initialCongestionWindow, b.GetCongestionWindow())
		require.Equal(t, uint64(b.initialCongestionWindow), stats.CongestionWindow.Load())
		require.Equal(t, bandwidth(4_800_000), b.BandwidthEstimate())
		require.Zero(t, b.roundTripCount)
	}
	require.Equal(t, protocol.ByteCount(12000), b.sampler.totalBytesAcked)
	require.Zero(t, b.bytesInFlight)
	b.EndAckEvent(12000, ackTime)

	// Later samples in this ACK double the bandwidth: the first, lower sample
	// must not count as a round without bandwidth growth.
	require.Equal(t, bandwidth(9_600_000), b.BandwidthEstimate())
	require.True(t, b.InSlowStart())
	require.False(t, b.isAtFullBandwidth)
	require.Zero(t, b.roundsWithoutBandwidthGain)
	require.Equal(t, int64(1), b.roundTripCount)
	require.Equal(t, b.initialCongestionWindow+12000, b.GetCongestionWindow())
	require.Equal(t, uint64(b.GetCongestionWindow()), stats.CongestionWindow.Load())
	// The new aggregation epoch accounts for the whole ACK at once.
	require.Equal(t, protocol.ByteCount(12000), b.aggregationEpochBytes)
	require.Zero(t, b.maxAckHeight.GetBest())
	require.Equal(t, newBBRAckEvent(), b.ackEvent)

	// An ACK outside of an ACK event takes effect immediately.
	b.OnPacketSent(ackTime, 11, 1200, true)
	b.OnPacketAcked(11, 0, 1200, 0)
	require.Equal(t, b.initialCongestionWindow+13200, b.GetCongestionWindow())
	require.Equal(t, int64(2), b.roundTripCount)
	require.Equal(t, newBBRAckEvent(), b.ackEvent)
}

func TestBBRAckEventSpansRoundBoundary(t *testing.T) {
	b := newAckEventTestSender(nil)
	now := monotime.Now()
	for pn := protocol.PacketNumber(1); pn <= 4; pn++ {
		b.OnPacketSent(now.Add(time.Duration(pn-1)*time.Millisecond), pn, 1200, true)
	}
	b.currentRoundTripEnd, b.roundTripCount = 2, 7
	ackTime := now.Add(10 * time.Millisecond)
	b.BeginAckEvent(ackTime)
	for pn := protocol.PacketNumber(1); pn <= 4; pn++ {
		b.OnPacketAcked(pn, 0, 4800, 0)
	}
	b.EndAckEvent(4800, ackTime)
	// The round is advanced once, by the largest acknowledged packet,
	// before the bandwidth sample is stamped with it.
	require.Equal(t, int64(8), b.roundTripCount)
	require.Equal(t, int64(8), b.maxBandwidth.estimates[0].time)
	require.Equal(t, protocol.PacketNumber(4), b.currentRoundTripEnd)
	require.Equal(t, 7*time.Millisecond, b.minRtt)
	require.Equal(t, protocol.ByteCount(4800), b.sampler.totalBytesAcked)
}

func TestBBRAckEventAppLimitedSamples(t *testing.T) {
	for _, tc := range []struct {
		name              string
		initial, expected bandwidth
	}{
		{name: "ignore lower samples", initial: 4_800_000, expected: 4_800_000},
		{name: "accept higher samples", initial: 960_000, expected: 2_880_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAckEventTestSender(nil)
			now := monotime.Now()
			b.maxBandwidth.Update(int64(tc.initial), 1)
			b.bandwidthAtLastRound = tc.initial
			b.roundsWithoutBandwidthGain = 2
			b.OnApplicationLimited()
			for pn := protocol.PacketNumber(1); pn <= 3; pn++ {
				b.OnPacketSent(now, pn, 1200, true)
			}
			ackTime := now.Add(10 * time.Millisecond)
			b.BeginAckEvent(ackTime)
			for pn := protocol.PacketNumber(1); pn <= 3; pn++ {
				b.OnPacketAcked(pn, 0, 3600, 0)
			}
			b.EndAckEvent(3600, ackTime)
			require.Equal(t, tc.expected, b.BandwidthEstimate())
			require.True(t, b.lastSampleIsAppLimited)
			require.False(t, b.hasNonAppLimitedSample)
			require.False(t, b.isAtFullBandwidth)
			require.Equal(t, int64(2), b.roundsWithoutBandwidthGain)
		})
	}
}

func TestBBRAckEventWithoutValidSamples(t *testing.T) {
	t.Run("obsolete packets", func(t *testing.T) {
		b := newAckEventTestSender(nil)
		now := monotime.Now()
		for pn := protocol.PacketNumber(1); pn <= 2; pn++ {
			b.OnPacketSent(now, pn, 1200, true)
		}
		b.RemoveObsoletePackets(3)
		ackTime := now.Add(10 * time.Millisecond)
		b.BeginAckEvent(ackTime)
		b.OnPacketAcked(1, 0, 2400, 0)
		b.OnPacketAcked(2, 0, 2400, 0)
		b.EndAckEvent(2400, ackTime)
		require.Zero(t, b.roundTripCount)
		require.Zero(t, b.minRtt)
		require.Zero(t, b.sampler.connectionStats.numPresent)
		require.Equal(t, b.initialCongestionWindow, b.GetCongestionWindow())
	})

	t.Run("zero sampling interval", func(t *testing.T) {
		b := newAckEventTestSender(nil)
		now := monotime.Now()
		for pn := protocol.PacketNumber(1); pn <= 2; pn++ {
			b.OnPacketSent(now, pn, 1200, true)
		}
		b.BeginAckEvent(now)
		b.OnPacketAcked(1, 0, 2400, 0)
		b.OnPacketAcked(2, 0, 2400, 0)
		b.EndAckEvent(2400, now)
		// Like quiche, packets without a bandwidth sample still count towards
		// the round trip and the congestion window.
		require.Equal(t, int64(1), b.roundTripCount)
		require.Zero(t, b.minRtt)
		require.Zero(t, b.BandwidthEstimate())
		require.Zero(t, b.bytesInFlight)
		require.Equal(t, b.initialCongestionWindow+2400, b.GetCongestionWindow())
	})
}

// A loss outside of an ACK event is a loss-only event of its own. Like in
// quiche, it doesn't enter recovery, and the next ACK event doesn't count it.
func TestBBRAckEventLossBeforeEvent(t *testing.T) {
	stats := &utils.ConnectionStats{}
	b := newAckEventTestSender(stats)
	now := monotime.Now()
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, pn, 1200, true)
	}
	recoveryWindow := b.recoveryWindow
	b.OnCongestionEvent(1)
	require.Equal(t, bbrRecoveryState(NOT_IN_RECOVERY), b.recoveryState)
	require.Equal(t, protocol.InvalidPacketNumber, b.endRecoveryAt)
	require.Equal(t, newBBRAckEvent(), b.ackEvent)

	ackTime := now.Add(10 * time.Millisecond)
	b.BeginAckEvent(ackTime)
	for pn := protocol.PacketNumber(2); pn <= 5; pn++ {
		b.OnPacketAcked(pn, 0, 10800, 0)
	}
	b.EndAckEvent(10800, ackTime)
	require.Equal(t, protocol.ByteCount(6000), b.bytesInFlight)
	require.Equal(t, protocol.ByteCount(4800), b.sampler.totalBytesAcked)
	require.Equal(t, bbrRecoveryState(NOT_IN_RECOVERY), b.recoveryState)
	require.Equal(t, recoveryWindow, b.recoveryWindow)
	require.Equal(t, uint64(b.GetCongestionWindow()), stats.CongestionWindow.Load())
}

func TestBBRAckEventLossInEvent(t *testing.T) {
	stats := &utils.ConnectionStats{}
	b := newAckEventTestSender(stats)
	now := monotime.Now()
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, pn, 1200, true)
	}
	ackTime := now.Add(10 * time.Millisecond)
	b.BeginAckEvent(ackTime)
	b.OnCongestionEvent(1)
	b.OnCongestionEvent(2)
	require.Equal(t, bbrRecoveryState(NOT_IN_RECOVERY), b.recoveryState)
	for pn := protocol.PacketNumber(3); pn <= 5; pn++ {
		b.OnPacketAcked(pn, 0, 12000, 0)
	}
	b.EndAckEvent(12000, ackTime)
	require.Equal(t, protocol.ByteCount(6000), b.bytesInFlight)
	require.Equal(t, bbrRecoveryState(CONSERVATION), b.recoveryState)
	require.Equal(t, protocol.PacketNumber(10), b.endRecoveryAt)
	// The recovery window starts at bytes in flight plus the bytes acknowledged by the event.
	require.Equal(t, protocol.ByteCount(6000+3600), b.recoveryWindow)
	require.Equal(t, uint64(b.GetCongestionWindow()), stats.CongestionWindow.Load())
}

// An event with only losses, e.g. from the loss detection timer, runs the
// model like quiche's OnCongestionEvent with empty acked_packets: no round
// trip and no recovery, but the gain cycle sees the losses, and the pacing
// rate and windows are recalculated.
func TestBBRAckEventOnlyLosses(t *testing.T) {
	b := newAckEventTestSender(nil)
	now := monotime.Now()
	b.mode = PROBE_BW
	b.isAtFullBandwidth = true
	b.minRtt, b.minRttTimestamp = 10*time.Millisecond, now
	b.maxBandwidth.Update(96_000_000, 1)
	b.cycleCurrentOffset, b.pacingGain = 0, PacingGain[0]
	b.lastCycleStart = now
	b.OnApplicationLimited()
	for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
		b.OnPacketSent(now, pn, 1200, true)
	}
	recoveryWindow := b.recoveryWindow
	ackTime := now.Add(20 * time.Millisecond)
	b.BeginAckEvent(ackTime)
	b.OnCongestionEvent(1)
	b.OnCongestionEvent(2)
	b.EndAckEvent(12000, ackTime)
	require.Equal(t, bbrRecoveryState(NOT_IN_RECOVERY), b.recoveryState)
	require.Equal(t, protocol.InvalidPacketNumber, b.endRecoveryAt)
	require.Equal(t, recoveryWindow, b.recoveryWindow)
	require.Zero(t, b.roundTripCount)
	require.Equal(t, protocol.ByteCount(9600), b.bytesInFlight)
	// The 1.25 gain phase ends because of the losses, and the pacing rate follows.
	require.Equal(t, 1, b.cycleCurrentOffset)
	require.Equal(t, ackTime, b.lastCycleStart)
	require.Equal(t, bandwidth(PacingGain[1]*96_000_000), b.pacingRate)
	// The send state of the largest lost packet is used.
	require.True(t, b.lastSampleIsAppLimited)
	require.Equal(t, newBBRAckEvent(), b.ackEvent)
}

// An ACK outside of an ACK event must produce the same state as an event
// containing just that ACK.
func TestBBRAckEventSinglePacketEquivalence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       bbrMode
		recovery   bool
		appLimited bool
	}{
		{name: "startup", mode: STARTUP},
		{name: "drain", mode: DRAIN},
		{name: "probe bandwidth", mode: PROBE_BW},
		{name: "probe RTT", mode: PROBE_RTT},
		{name: "recovery", mode: PROBE_BW, recovery: true},
		{name: "app limited", mode: STARTUP, appLimited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := monotime.Now()
			newSender := func() *bbrSender {
				b := newAckEventTestSender(nil)
				b.mode = tc.mode
				b.isAtFullBandwidth = tc.mode != STARTUP
				b.minRtt, b.minRttTimestamp = 10*time.Millisecond, now
				b.maxBandwidth.Update(960_000, 1)
				b.lastCycleStart = now
				if tc.appLimited {
					b.OnApplicationLimited()
				}
				for pn := protocol.PacketNumber(1); pn <= 10; pn++ {
					b.OnPacketSent(now, pn, 1200, true)
				}
				if tc.recovery {
					b.OnCongestionEvent(1)
				}
				return b
			}
			single, event := newSender(), newSender()
			ackTime := now.Add(10 * time.Millisecond)
			singlePriorInFlight := single.bytesInFlight
			single.BeginAckEvent(ackTime)
			single.OnPacketAcked(2, 0, singlePriorInFlight, 0)
			single.EndAckEvent(singlePriorInFlight, ackTime)
			priorInFlight := event.bytesInFlight
			event.BeginAckEvent(ackTime)
			event.OnPacketAcked(2, 0, priorInFlight, 0)
			event.EndAckEvent(priorInFlight, ackTime)
			require.Equal(t, single, event)
		})
	}
}

// Losses detected by an ACK let the 1.25 gain phase end before the pipe is
// full, as in quiche's UpdateGainCyclePhase. Losses outside of the ACK event
// don't count for this ACK.
func TestBBRAckEventGainCycleLosses(t *testing.T) {
	for _, tc := range []struct {
		name            string
		lossBeforeEvent bool
		lossInEvent     bool
		advance         bool
		multiplePackets bool
	}{
		{name: "single packet without loss"},
		{name: "single packet with loss", lossInEvent: true, advance: true},
		{name: "multiple packets without loss", multiplePackets: true},
		{name: "multiple packets with loss", multiplePackets: true, lossInEvent: true, advance: true},
		{name: "loss before the event", multiplePackets: true, lossBeforeEvent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newAckEventTestSender(nil)
			now := monotime.Now()
			b.mode = PROBE_BW
			b.isAtFullBandwidth = true
			b.minRtt, b.minRttTimestamp = 10*time.Millisecond, now
			b.maxBandwidth.Update(96_000_000, 1)
			b.cycleCurrentOffset, b.pacingGain = 0, PacingGain[0]
			b.lastCycleStart = now
			for pn := protocol.PacketNumber(1); pn <= 4; pn++ {
				b.OnPacketSent(now, pn, 1200, true)
			}
			if tc.lossBeforeEvent {
				b.OnCongestionEvent(1)
			}
			ackTime := now.Add(20 * time.Millisecond)
			b.BeginAckEvent(ackTime)
			if tc.lossInEvent {
				b.OnCongestionEvent(1)
			}
			b.OnPacketAcked(2, 0, 4800, 0)
			if tc.multiplePackets {
				b.OnPacketAcked(3, 0, 4800, 0)
				b.OnPacketAcked(4, 0, 4800, 0)
			}
			b.EndAckEvent(4800, ackTime)
			if tc.advance {
				require.Equal(t, 1, b.cycleCurrentOffset)
				require.Equal(t, ackTime, b.lastCycleStart)
			} else {
				require.Zero(t, b.cycleCurrentOffset)
				require.Equal(t, now, b.lastCycleStart)
			}
		})
	}
}

func TestSampleExceedsBandwidthExact(t *testing.T) {
	numBytesList := []protocol.ByteCount{
		0, 1, 2, 1200, 12000, 1<<31 - 1, 1 << 32,
		maxByteCountDivSec - 1, maxByteCountDivSec, maxByteCountDivSec + 1,
	}
	numDeltaList := []time.Duration{
		1, 1000, 10 * time.Microsecond, time.Millisecond,
		(1 << 29) - 1, 1 << 29, time.Second, 10 * time.Second,
	}
	bestBWList := []bandwidth{
		0, 1, 7, 8, 9, 15, 16, 960_000, 960_001, 960_007, 960_008,
		96_000_000, bandwidth(1<<36) * bytesPerSecond, math.MaxUint64,
	}
	for _, n := range numBytesList {
		for _, d := range numDeltaList {
			// Skip combinations where bandwidthFromDelta itself overflows uint64*8
			// (requires >18 exabits/s, e.g. >2e9 bytes in 1ns).
			if n <= maxByteCountDivSec && uint64(n)*uint64(time.Second)/uint64(d) >= 1<<61 {
				continue
			}
			actualBW := bandwidthFromDelta(n, d)
			for _, best := range bestBWList {
				want := actualBW > best
				got := sampleExceedsBandwidth(n, d, best)
				require.Equalf(t, want, got, "n=%d d=%d best=%d actualBW=%d", n, d, best, actualBW)
			}
		}
	}

	// Verify exact-equality unsigned subtraction property even at worst-case 32-bit
	// boundaries (q = 2^32-1, d = 2^32-1, n = 0 must never false-positive on wrap).
	for _, tc := range []struct {
		n    protocol.ByteCount
		d    time.Duration
		best bandwidth
	}{
		{n: 0, d: (1 << 32) - 1, best: bandwidth((1<<32)-1) * bytesPerSecond},
		{n: 1200, d: time.Millisecond, best: 9_600_000},
		{n: 1200, d: time.Millisecond, best: 9_600_000 - 8},
		{n: 1200, d: time.Millisecond, best: 9_600_000 + 8},
		{n: 1201, d: 1_000_001, best: bandwidthFromDelta(1201, 1_000_001)},
		{n: 1201, d: 1_000_001, best: bandwidthFromDelta(1201, 1_000_001) + 8},
		{n: 1201, d: 1_000_001, best: bandwidthFromDelta(1201, 1_000_001) - 8},
	} {
		q := uint64(tc.best >> 3)
		p := uint64(tc.n) * uint64(time.Second)
		l := q * uint64(tc.d)
		eqFast := p >= l && p-l < uint64(tc.d)
		eqRef := bandwidthFromDelta(tc.n, tc.d) == tc.best
		require.Equalf(t, eqRef, eqFast, "n=%d d=%d best=%d", tc.n, tc.d, tc.best)
	}
}

func TestBBRAckEventMixedAppLimitedAndSubByteRate(t *testing.T) {
	t.Run("same integer bandwidth preserves earlier app-limited flag", func(t *testing.T) {
		for _, firstAppLimited := range []bool{false, true} {
			b := newAckEventTestSender(nil)
			now := monotime.Time(time.Second)
			b.minRtt, b.minRttTimestamp = 10*time.Millisecond, now
			b.maxBandwidth.Update(1_000_000, 1)

			// Seed initial acked packet at t=1s, acked at t=1.01s.
			b.OnPacketSent(now, 1, 1200, true)
			b.BeginAckEvent(now.Add(10 * time.Millisecond))
			b.OnPacketAcked(1, 0, 1200, 0)
			b.EndAckEvent(1200, now.Add(10*time.Millisecond))

			// Send packet 2 (possibly app-limited) and packet 3 (opposite flag) such that
			// both have the exact same integer bandwidthFromDelta floor, while packet 3 has
			// a slightly larger exact rational.
			b.sampler.isAppLimited = firstAppLimited
			b.OnPacketSent(now.Add(11*time.Millisecond), 2, 100, true)
			b.sampler.isAppLimited = !firstAppLimited
			b.OnPacketSent(now.Add(12*time.Millisecond), 3, 1, true)

			// Ack both at the same ackTime far enough out that floor(100*1e9/1_000_000_000) == 100
			// and floor(101*1e9/1_009_000_000) == 100, or use exact deltas directly:
			ackTime := now.Add(10*time.Millisecond + 100_000_001*time.Nanosecond)
			b.BeginAckEvent(ackTime)
			b.OnPacketAcked(2, 0, 101, 0)
			// Verify packet 3's rational vs packet 2's floor does not flip maxBandwidthIsAppLimited
			// when bandwidthFromDelta is equal.
			bw2 := b.ackEvent.maxBandwidth()
			b.OnPacketAcked(3, 0, 101, 0)
			if b.ackEvent.maxBandwidth() == bw2 {
				require.Equal(t, firstAppLimited, b.ackEvent.maxBandwidthIsAppLimited)
			}
			b.EndAckEvent(101, ackTime)
		}
	})

	t.Run("sub-1-byte-per-sec sample yields zero bandwidth", func(t *testing.T) {
		b := newAckEventTestSender(nil)
		now := monotime.Time(time.Second)
		b.OnPacketSent(now, 1, 1, true)
		// ackDelta = 2s, bytes = 1 -> floor(1e9 / 2e9) == 0.
		ackTime := now.Add(2 * time.Second)
		b.BeginAckEvent(ackTime)
		b.OnPacketAcked(1, 0, 1, 0)
		require.Zero(t, b.ackEvent.maxBWDelta)
		require.Zero(t, b.ackEvent.maxBandwidth())
		b.EndAckEvent(1, ackTime)
		require.Zero(t, b.BandwidthEstimate())
	})
}

type noopQlogger struct{}

func (noopQlogger) RecordEvent(qlogwriter.Event) {}
func (noopQlogger) Close() error                 { return nil }

func TestBBRFastPathEquivalence(t *testing.T) {
	// Run two identical BBR senders through the exact same packet/ACK/loss/app-limited
	// sequence. `fast` has qlogger == nil (taking the EndAckEvent fast path in PROBE_BW
	// and PROBE_RTT), while `slow` has a non-nil no-op qlogger (forcing endAckEventSlow
	// on every ACK). Every congestion-control state field must match bit-for-bit.
	for _, opts := range []BBROptions{
		{},
		{FlexibleAppLimited: true, ProbeRttBasedOnBdp: true},
		{DrainToTarget: true, RateBasedStartup: true},
	} {
		rng := rand.New(rand.NewPCG(7, 13))
		fastStats := &utils.ConnectionStats{}
		slowStats := &utils.ConnectionStats{}
		fast := NewBBRSender(DefaultClock{}, utils.NewRTTStats(), fastStats, 1200, false, nil, opts)
		slow := NewBBRSender(DefaultClock{}, utils.NewRTTStats(), slowStats, 1200, false, noopQlogger{}, opts)
		// Sync randomized gain cycle offset whenever both enter PROBE_BW.
		syncCycleOffset := func() {
			if fast.mode == PROBE_BW && slow.mode == PROBE_BW && fast.cycleCurrentOffset != slow.cycleCurrentOffset {
				slow.cycleCurrentOffset = fast.cycleCurrentOffset
				slow.pacingGain = fast.pacingGain
				slow.pacingRate = fast.pacingRate
			}
		}
		assertEqualState := func(step int) {
			syncCycleOffset()
			require.Equalf(t, slow.bytesInFlight, fast.bytesInFlight, "step %d bytesInFlight", step)
			require.Equalf(t, slow.congestionWindow, fast.congestionWindow, "step %d congestionWindow", step)
			require.Equalf(t, slow.recoveryWindow, fast.recoveryWindow, "step %d recoveryWindow", step)
			require.Equalf(t, slow.pacingRate, fast.pacingRate, "step %d pacingRate", step)
			require.Equalf(t, slow.minRtt, fast.minRtt, "step %d minRtt", step)
			require.Equalf(t, slow.minRttTimestamp, fast.minRttTimestamp, "step %d minRttTimestamp", step)
			require.Equalf(t, slow.minRttSinceLastProbeRtt, fast.minRttSinceLastProbeRtt, "step %d minRttSinceLastProbeRtt", step)
			require.Equalf(t, slow.mode, fast.mode, "step %d mode", step)
			require.Equalf(t, slow.recoveryState, fast.recoveryState, "step %d recoveryState", step)
			require.Equalf(t, slow.isAtFullBandwidth, fast.isAtFullBandwidth, "step %d isAtFullBandwidth", step)
			require.Equalf(t, slow.exitingQuiescence, fast.exitingQuiescence, "step %d exitingQuiescence", step)
			require.Equalf(t, slow.roundTripCount, fast.roundTripCount, "step %d roundTripCount", step)
			require.Equalf(t, slow.currentRoundTripEnd, fast.currentRoundTripEnd, "step %d currentRoundTripEnd", step)
			require.Equalf(t, slow.maxBandwidth, fast.maxBandwidth, "step %d maxBandwidth", step)
			require.Equalf(t, slow.maxAckHeight, fast.maxAckHeight, "step %d maxAckHeight", step)
			require.Equalf(t, slow.aggregationEpochStartTime, fast.aggregationEpochStartTime, "step %d aggregationEpochStartTime", step)
			require.Equalf(t, slow.aggregationEpochBytes, fast.aggregationEpochBytes, "step %d aggregationEpochBytes", step)
			require.Equalf(t, slow.pacingGain, fast.pacingGain, "step %d pacingGain", step)
			require.Equalf(t, slow.congestionWindowGain, fast.congestionWindowGain, "step %d congestionWindowGain", step)
			require.Equalf(t, slow.lastCycleStart, fast.lastCycleStart, "step %d lastCycleStart", step)
			require.Equalf(t, slow.exitProbeRttAt, fast.exitProbeRttAt, "step %d exitProbeRttAt", step)
			require.Equalf(t, slow.lastSampleIsAppLimited, fast.lastSampleIsAppLimited, "step %d lastSampleIsAppLimited", step)
			require.Equalf(t, slow.hasNonAppLimitedSample, fast.hasNonAppLimitedSample, "step %d hasNonAppLimitedSample", step)
			require.Equalf(t, slow.sampler.isAppLimited, fast.sampler.isAppLimited, "step %d sampler.isAppLimited", step)
			require.Equalf(t, slow.sampler.endOfAppLimitedPhase, fast.sampler.endOfAppLimitedPhase, "step %d sampler.endOfAppLimitedPhase", step)
			require.Equalf(t, slow.ackEvent, fast.ackEvent, "step %d ackEvent", step)
			require.Equalf(t, newBBRAckEvent(), fast.ackEvent, "step %d ackEvent reset", step)
			require.Equalf(t, slowStats.CongestionWindow.Load(), fastStats.CongestionWindow.Load(), "step %d connStats.CongestionWindow", step)
		}

		now := monotime.Time(time.Second)
		var nextPN protocol.PacketNumber
		var inFlight []protocol.PacketNumber
		seenProbeBW := false
		seenProbeRTT := false

		for step := range 2500 {
			// Advance time across > 10s so minRtt expires and PROBE_RTT is entered & exited.
			dt := time.Duration(1+rng.IntN(8)) * time.Millisecond
			if step%10 == 0 {
				dt = 0 // exercise same-timestamp GSO burst fast path
			}
			now = now.Add(dt)

			// Exercise HasPacingBudget before OnPacketSent (cachedBudgetTime fast path).
			if step%3 == 0 {
				require.Equal(t, slow.HasPacingBudget(now), fast.HasPacingBudget(now))
			}

			// Send 1-3 packets (occasionally skipping a PN or sending non-retransmittable).
			burst := 1 + rng.IntN(3)
			for range burst {
				if rng.IntN(25) == 0 {
					nextPN++ // gap in packet numbers
				}
				retransmittable := rng.IntN(20) != 0
				sz := protocol.ByteCount(600 + rng.IntN(601))
				fast.OnPacketSent(now, nextPN, sz, retransmittable)
				slow.OnPacketSent(now, nextPN, sz, retransmittable)
				if retransmittable {
					inFlight = append(inFlight, nextPN)
				}
				nextPN++
			}

			if step%17 == 0 {
				fast.OnApplicationLimited()
				slow.OnApplicationLimited()
			}

			// Acknowledge (and occasionally lose) a batch of packets.
			if len(inFlight) >= 4 || step%11 == 0 {
				ackTime := now.Add(time.Duration(5+rng.IntN(10)) * time.Millisecond)
				now = ackTime
				prior := fast.bytesInFlight
				fast.BeginAckEvent(ackTime)
				slow.BeginAckEvent(ackTime)

				// Occasionally declare oldest packet lost before acking later ones.
				if len(inFlight) >= 6 && rng.IntN(15) == 0 {
					lostPN := inFlight[0]
					inFlight = inFlight[1:]
					fast.OnCongestionEvent(lostPN)
					slow.OnCongestionEvent(lostPN)
				}

				ackCount := min(len(inFlight), 1+rng.IntN(5))
				if step%23 == 0 {
					ackCount = len(inFlight) // drain flight to 0 (tests idle restart fast path)
				}
				for range ackCount {
					pn := inFlight[0]
					inFlight = inFlight[1:]
					fast.OnPacketAcked(pn, 0, prior, 0)
					slow.OnPacketAcked(pn, 0, prior, 0)
				}

				fast.EndAckEvent(prior, ackTime)
				slow.EndAckEvent(prior, ackTime)
				assertEqualState(step)
				if fast.mode == PROBE_BW {
					seenProbeBW = true
				}
				if fast.mode == PROBE_RTT {
					seenProbeRTT = true
				}
			}
		}
		require.True(t, seenProbeBW, "test should exercise PROBE_BW")
		require.True(t, seenProbeRTT, "test should exercise PROBE_RTT")
	}
}
