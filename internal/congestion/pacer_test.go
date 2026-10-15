package congestion

import (
	"math"
	"math/bits"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestPacerPacing(t *testing.T) {
	rate := 50 * bandwidth(initialMaxDatagramSize) * bytesPerSecond // 50 full-size packets per second
	p := newPacer(initialMaxDatagramSize)
	now := monotime.Now()
	require.Zero(t, p.TimeUntilSend(rate))
	budget := p.Budget(now, rate)
	require.Equal(t, maxBurstSizePackets*initialMaxDatagramSize, budget)

	// consume the initial budget by sending packets
	for budget > 0 {
		require.Zero(t, p.TimeUntilSend(rate))
		require.Equal(t, budget, p.Budget(now, rate))
		p.SentPacket(now, initialMaxDatagramSize, rate)
		budget -= initialMaxDatagramSize
	}

	// now packets are being paced
	for range 5 {
		require.Zero(t, p.Budget(now, rate))
		nextPacket := p.TimeUntilSend(rate)
		require.NotZero(t, nextPacket)
		require.Equal(t, time.Second/50, nextPacket.Sub(now))
		now = nextPacket
		p.SentPacket(now, initialMaxDatagramSize, rate)
	}

	nextPacket := p.TimeUntilSend(rate)
	require.Equal(t, time.Second/50, nextPacket.Sub(now))
	// send this packet a bit later, simulating timer delay
	p.SentPacket(nextPacket.Add(time.Millisecond), initialMaxDatagramSize, rate)
	// the next packet should be paced again, without a delay
	require.Equal(t, time.Second/50, p.TimeUntilSend(rate).Sub(nextPacket))

	// now send a half-size packet
	now = p.TimeUntilSend(rate)
	p.SentPacket(now, initialMaxDatagramSize/2, rate)
	require.Equal(t, initialMaxDatagramSize/2, p.Budget(now, rate))
	require.Equal(t, time.Second/100, p.TimeUntilSend(rate).Sub(now))
	p.SentPacket(p.TimeUntilSend(rate), initialMaxDatagramSize/2, rate)

	now = p.TimeUntilSend(rate)
	// budget accumulates if no packets are sent for a while
	// we should have accumulated budget to send a burst now
	require.Equal(t, 5*initialMaxDatagramSize, p.Budget(now.Add(4*time.Second/50), rate))
	// but the budget is capped at the max burst size
	require.Equal(t, maxBurstSizePackets*initialMaxDatagramSize, p.Budget(now.Add(time.Hour), rate))
	p.SentPacket(now, initialMaxDatagramSize, rate)
	require.Zero(t, p.Budget(now, rate))

	// reduce the rate
	rate = 10 * bandwidth(initialMaxDatagramSize) * bytesPerSecond // 10 full-size packets per second
	require.Equal(t, time.Second/10, p.TimeUntilSend(rate).Sub(now))
}

func TestPacerUpdatePacketSize(t *testing.T) {
	const rate = 50 * bandwidth(initialMaxDatagramSize) * bytesPerSecond // 50 full-size packets per second
	p := newPacer(initialMaxDatagramSize)

	// consume the initial budget by sending packets
	now := monotime.Now()
	for p.Budget(now, rate) > 0 {
		p.SentPacket(now, initialMaxDatagramSize, rate)
	}

	require.Equal(t, time.Second/50, p.TimeUntilSend(rate).Sub(now))
	// Double the packet size. We now need to wait twice as long to send the next packet.
	const newDatagramSize = 2 * initialMaxDatagramSize
	p.SetMaxDatagramSize(newDatagramSize)
	require.Equal(t, 2*time.Second/50, p.TimeUntilSend(rate).Sub(now))

	// check that the maximum burst size is updated
	require.Equal(t, maxBurstSizePackets*newDatagramSize, p.Budget(now.Add(time.Hour), rate))
}

func TestPacerFastPacing(t *testing.T) {
	const rate = 10000 * bandwidth(initialMaxDatagramSize) * bytesPerSecond // 10,000 full-size packets per second
	p := newPacer(initialMaxDatagramSize)

	// consume the initial budget by sending packets
	now := monotime.Now()
	for p.Budget(now, rate) > 0 {
		p.SentPacket(now, initialMaxDatagramSize, rate)
	}

	// If we were pacing by packet, we'd expect the next packet to send in 1/10ms.
	// However, we don't want to arm the pacing timer for less than 1ms,
	// so we wait for 1ms, and then send 10 packets in a burst.
	require.Equal(t, time.Millisecond, p.TimeUntilSend(rate).Sub(now))
	require.Equal(t, 10*initialMaxDatagramSize, p.Budget(now.Add(time.Millisecond), rate))

	now = now.Add(time.Millisecond)
	for range 10 {
		require.NotZero(t, p.Budget(now, rate))
		p.SentPacket(now, initialMaxDatagramSize, rate)
	}
	require.Zero(t, p.Budget(now, rate))
	require.Equal(t, time.Millisecond, p.TimeUntilSend(rate).Sub(now))
}

func TestPacerNoOverflows(t *testing.T) {
	const rate bandwidth = math.MaxUint64
	p := newPacer(initialMaxDatagramSize)
	now := monotime.Now()
	p.SentPacket(now, initialMaxDatagramSize, rate)
	for range 100000 {
		require.NotZero(t, p.Budget(now.Add(time.Duration(rand.Int64N(math.MaxInt64))), rate))
	}

	burstCount := 1
	for p.Budget(now, rate) > 0 {
		burstCount++
		p.SentPacket(now, initialMaxDatagramSize, rate)
	}
	require.Equal(t, maxBurstSizePackets, burstCount)
	require.Zero(t, p.Budget(now, rate))

	next := p.TimeUntilSend(rate)
	require.Equal(t, next.Sub(now), minPacingDelay)
	require.Greater(t, p.Budget(next, rate), initialMaxDatagramSize)
}

// referencePacer is the unoptimized token-bucket pacer implementation used to
// verify exact equivalence of all caching and arithmetic fast paths.
type referencePacer struct {
	budgetAtLastSent protocol.ByteCount
	maxDatagramSize  protocol.ByteCount
	lastSentTime     monotime.Time
}

func (p *referencePacer) timeScaledBandwidth(d time.Duration, rate bandwidth) protocol.ByteCount {
	bw := uint64(rate / bytesPerSecond)
	if bw == 0 {
		return 0
	}
	hi, lo := bits.Mul64(bw, uint64(d))
	if hi != 0 {
		return maxBurstSizePackets * p.maxDatagramSize
	}
	return protocol.ByteCount(lo / 1e9)
}

func (p *referencePacer) maxBurstSize(rate bandwidth) protocol.ByteCount {
	return max(
		p.timeScaledBandwidth(minPacingDelay+protocol.TimerGranularity, rate),
		maxBurstSizePackets*p.maxDatagramSize,
	)
}

func (p *referencePacer) Budget(now monotime.Time, rate bandwidth) protocol.ByteCount {
	if p.lastSentTime.IsZero() {
		return p.maxBurstSize(rate)
	}
	delta := now.Sub(p.lastSentTime)
	var added protocol.ByteCount
	if delta > 0 {
		added = p.timeScaledBandwidth(delta, rate)
	}
	budget := p.budgetAtLastSent + added
	if added > 0 && budget < p.budgetAtLastSent {
		budget = protocol.MaxByteCount
	}
	return min(p.maxBurstSize(rate), budget)
}

func (p *referencePacer) SentPacket(sendTime monotime.Time, size protocol.ByteCount, rate bandwidth) {
	budget := p.Budget(sendTime, rate)
	if size >= budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *referencePacer) TimeUntilSend(rate bandwidth) monotime.Time {
	if p.lastSentTime.IsZero() || p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	diff := 1e9 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := uint64(rate / bytesPerSecond)
	d := diff / bw
	if diff%bw > 0 {
		d++
	}
	return p.lastSentTime.Add(max(minPacingDelay, time.Duration(d)*time.Nanosecond))
}

func TestPacerMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	rates := []bandwidth{
		bytesPerSecond,
		10 * bandwidth(initialMaxDatagramSize) * bytesPerSecond,
		50 * bandwidth(initialMaxDatagramSize) * bytesPerSecond,
		5_000 * bandwidth(initialMaxDatagramSize) * bytesPerSecond,  // ~48 Mbps (near minBurst)
		100_000 * bandwidth(initialMaxDatagramSize) * bytesPerSecond, // ~960 Mbps (high burst > minBurst)
		bandwidth(maxBurstBwLimit) * bytesPerSecond,
		bandwidth(maxBurstBwLimit+1) * bytesPerSecond,
		math.MaxUint64,
	}

	p := newPacer(initialMaxDatagramSize)
	ref := &referencePacer{maxDatagramSize: initialMaxDatagramSize}

	// Explicitly cover zero timestamp, rate drops at same timestamp, and datagram shrink.
	require.Equal(t, ref.Budget(0, rates[4]), p.Budget(0, rates[4]))
	require.Equal(t, ref.TimeUntilSend(rates[4]), p.TimeUntilSend(rates[4]))
	p.SentPacket(0, initialMaxDatagramSize, rates[4])
	ref.SentPacket(0, initialMaxDatagramSize, rates[4])
	require.Equal(t, ref.TimeUntilSend(rates[4]), p.TimeUntilSend(rates[4]))

	now := monotime.Time(time.Second)
	// Start at high rate (> minBurst), then lower rate at the exact same timestamp.
	p.SentPacket(now, 1200, rates[4])
	ref.SentPacket(now, 1200, rates[4])
	require.Equal(t, ref.Budget(now, rates[1]), p.Budget(now, rates[1]))
	p.SentPacket(now, 1200, rates[1])
	ref.SentPacket(now, 1200, rates[1])
	require.Equal(t, ref.Budget(now, rates[1]), p.Budget(now, rates[1]))

	// Shrink maxDatagramSize while budgetAtLastSent > new minBurst.
	now = now.Add(10 * time.Millisecond)
	p.SentPacket(now, 100, rates[4])
	ref.SentPacket(now, 100, rates[4])
	p.SetMaxDatagramSize(600)
	ref.maxDatagramSize = 600
	require.Equal(t, ref.Budget(now, rates[0]), p.Budget(now, rates[0]))
	require.Equal(t, ref.TimeUntilSend(rates[0]), p.TimeUntilSend(rates[0]))

	// Drain budget to 0, cache TimeUntilSend, then reset sendTime back to 0.
	for p.Budget(now, rates[2]) > 0 {
		p.SentPacket(now, 600, rates[2])
		ref.SentPacket(now, 600, rates[2])
	}
	require.Equal(t, ref.TimeUntilSend(rates[2]), p.TimeUntilSend(rates[2]))
	p.SentPacket(0, 600, rates[2])
	ref.SentPacket(0, 600, rates[2])
	require.Equal(t, ref.TimeUntilSend(rates[2]), p.TimeUntilSend(rates[2]))

	now = monotime.Time(2 * time.Second)
	for i := range 20000 {
		rate := rates[rng.IntN(len(rates))]
		switch rng.IntN(10) {
		case 0: // same timestamp
		case 1: // small backward jitter
			if now > monotime.Time(time.Millisecond) {
				now -= monotime.Time(rng.Int64N(int64(time.Millisecond)))
			}
		case 2: // large idle jump
			now += monotime.Time(rng.Int64N(int64(10 * time.Second)))
		default: // forward step (microseconds to milliseconds)
			now += monotime.Time(rng.Int64N(int64(5 * time.Millisecond)))
		}
		switch rng.IntN(6) {
		case 0, 1:
			require.Equalf(t, ref.Budget(now, rate), p.Budget(now, rate), "iter %d Budget mismatch", i)
		case 2, 3:
			sz := protocol.ByteCount(rng.IntN(2400) + 1)
			p.SentPacket(now, sz, rate)
			ref.SentPacket(now, sz, rate)
			require.Equalf(t, ref.budgetAtLastSent, p.budgetAtLastSent, "iter %d budgetAtLastSent mismatch", i)
		case 4:
			require.Equalf(t, ref.TimeUntilSend(rate), p.TimeUntilSend(rate), "iter %d TimeUntilSend mismatch", i)
		case 5:
			newMSS := protocol.ByteCount([]int{600, 1200, 1452, 2400}[rng.IntN(4)])
			p.SetMaxDatagramSize(newMSS)
			ref.maxDatagramSize = newMSS
		}
	}
}

func BenchmarkPacer(b *testing.B) {
	const rate = 50 * bandwidth(initialMaxDatagramSize) * bytesPerSecond // 50 full-size packets per second
	p := newPacer(initialMaxDatagramSize)

	now := monotime.Now()

	var i int
	for b.Loop() {
		i++
		for p.Budget(now, rate) > 0 {
			p.SentPacket(now, initialMaxDatagramSize, rate)
		}
		next := p.TimeUntilSend(rate)
		if i%2 == 0 {
			now = next
		} else {
			now = now.Add(100 * time.Millisecond)
		}
	}
}
