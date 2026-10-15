package congestion

import (
	"math"
	"math/bits"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

const maxBurstSizePackets = 10

// minPacingDelay is the minimum duration that is used for packet pacing
// If the packet packing frequency is higher, multiple packets might be sent at once.
// Example: For a packet pacing delay of 200μs, we would send 5 packets at once, wait for 1ms, and so forth.
const minPacingDelay = time.Millisecond

const (
	maxBurstDuration = minPacingDelay + protocol.TimerGranularity
	// timeScaledBandwidth(maxBurstDuration, rate) = (bw * maxBurstDuration) / time.Second.
	// Since time.Second is an exact multiple of maxBurstDuration, this simplifies to
	// bw / maxBurstDivisor whenever bw * maxBurstDuration does not overflow uint64.
	maxBurstDivisor = uint64(time.Second / maxBurstDuration)
	maxBurstBwLimit = math.MaxUint64 / uint64(maxBurstDuration)
)

// Compile-time check that time.Second is an exact multiple of maxBurstDuration.
var _ [time.Second % maxBurstDuration]struct{}

// The pacer implements a token bucket pacing algorithm.
type pacer struct {
	budgetAtLastSent  protocol.ByteCount
	maxDatagramSize   protocol.ByteCount
	minBurst          protocol.ByteCount
	lastSentTime      monotime.Time
	// fastBudgetTime equals lastSentTime whenever lastSentTime > 0,
	// budgetAtLastSent <= minBurst, and cachedBudgetTime == 0.
	// Otherwise it is invalidMonotime.
	fastBudgetTime    monotime.Time
	lastRate          bandwidth
	cachedMaxBurst    protocol.ByteCount
	cachedBudgetTime  monotime.Time
	cachedBudgetRate  bandwidth
	cachedBudget      protocol.ByteCount
	cachedDelayRate   bandwidth
	cachedPacketDelay monotime.Time
}

const invalidMonotime = monotime.Time(math.MinInt64)

func makePacer(maxDatagramSize protocol.ByteCount) pacer {
	minBurst := maxBurstSizePackets * maxDatagramSize
	return pacer{
		maxDatagramSize: maxDatagramSize,
		minBurst:        minBurst,
		fastBudgetTime:  invalidMonotime,
		cachedMaxBurst:  minBurst,
	}
}

func newPacer(maxDatagramSize protocol.ByteCount) *pacer {
	p := makePacer(maxDatagramSize)
	return &p
}

func (p *pacer) SentPacket(sendTime monotime.Time, size protocol.ByteCount, rate bandwidth) {
	if sendTime == p.fastBudgetTime && p.budgetAtLastSent >= size {
		p.budgetAtLastSent -= size
		return
	}
	p.sentPacketSlow(sendTime, size, rate)
}

//go:noinline
func (p *pacer) sentPacketSlow(sendTime monotime.Time, size protocol.ByteCount, rate bandwidth) {
	var budget protocol.ByteCount
	if sendTime != 0 && sendTime == p.cachedBudgetTime && rate == p.cachedBudgetRate {
		budget = p.cachedBudget
	} else if p.lastSentTime == 0 {
		if rate == p.lastRate {
			budget = p.cachedMaxBurst
		} else {
			budget = p.updateMaxBurst(rate)
		}
	} else {
		budget = p.budgetAtLastSent
		if delta := sendTime - p.lastSentTime; delta > 0 {
			if bw := uint64(rate / bytesPerSecond); bw != 0 {
				var added protocol.ByteCount
				if (bw | uint64(delta)) < 1<<32 {
					added = protocol.ByteCount((bw * uint64(delta)) / 1e9)
				} else {
					hi, lo := bits.Mul64(bw, uint64(delta))
					if hi != 0 {
						added = p.minBurst
					} else {
						added = protocol.ByteCount(lo / 1e9)
					}
				}
				budget += added
				if budget < p.budgetAtLastSent {
					budget = protocol.MaxByteCount
				}
			}
		}
		if budget > p.minBurst {
			maxBurst := p.cachedMaxBurst
			if rate != p.lastRate {
				maxBurst = p.updateMaxBurst(rate)
			}
			if budget > maxBurst {
				budget = maxBurst
			}
		}
	}
	if size >= budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
	if p.cachedBudgetTime != 0 {
		p.cachedBudgetTime = 0
	}
	if sendTime > 0 && p.budgetAtLastSent <= p.minBurst {
		p.fastBudgetTime = sendTime
	} else {
		p.fastBudgetTime = invalidMonotime
		if sendTime == 0 {
			p.cachedDelayRate = 0
		}
	}
}

func (p *pacer) Budget(now monotime.Time, rate bandwidth) protocol.ByteCount {
	if now == p.fastBudgetTime {
		return p.budgetAtLastSent
	}
	return p.budgetSlow(now, rate)
}

//go:noinline
func (p *pacer) budgetSlow(now monotime.Time, rate bandwidth) protocol.ByteCount {
	if now != 0 && now == p.cachedBudgetTime && rate == p.cachedBudgetRate {
		return p.cachedBudget
	}
	if p.lastSentTime == 0 {
		if rate == p.lastRate {
			return p.cachedMaxBurst
		}
		return p.updateMaxBurst(rate)
	}
	budget := p.budgetAtLastSent
	if delta := now - p.lastSentTime; delta > 0 {
		if bw := uint64(rate / bytesPerSecond); bw != 0 {
			var added protocol.ByteCount
			if (bw | uint64(delta)) < 1<<32 {
				added = protocol.ByteCount((bw * uint64(delta)) / 1e9)
			} else {
				hi, lo := bits.Mul64(bw, uint64(delta))
				if hi != 0 {
					added = p.minBurst
				} else {
					added = protocol.ByteCount(lo / 1e9)
				}
			}
			budget += added
			if budget < p.budgetAtLastSent {
				budget = protocol.MaxByteCount
			}
		}
	}
	if budget > p.minBurst {
		maxBurst := p.cachedMaxBurst
		if rate != p.lastRate {
			maxBurst = p.updateMaxBurst(rate)
		}
		if budget > maxBurst {
			budget = maxBurst
		}
	}
	if now > 0 {
		p.fastBudgetTime = invalidMonotime
		p.cachedBudgetTime = now
		p.cachedBudgetRate = rate
		p.cachedBudget = budget
	}
	return budget
}

func (p *pacer) updateMaxBurst(rate bandwidth) protocol.ByteCount {
	maxBurst := p.minBurst
	bw := uint64(rate / bytesPerSecond)
	if bw <= maxBurstBwLimit {
		if b := protocol.ByteCount(bw / maxBurstDivisor); b > maxBurst {
			maxBurst = b
		}
	}
	p.lastRate = rate
	p.cachedMaxBurst = maxBurst
	return maxBurst
}

// TimeUntilSend returns when the next packet should be sent.
// It returns zero if a packet can be sent immediately.
func (p *pacer) TimeUntilSend(rate bandwidth) monotime.Time {
	if rate == p.cachedDelayRate && p.budgetAtLastSent == 0 {
		return p.lastSentTime + p.cachedPacketDelay
	}
	return p.timeUntilSendSlow(rate)
}

//go:noinline
func (p *pacer) timeUntilSendSlow(rate bandwidth) monotime.Time {
	if p.lastSentTime.IsZero() || p.budgetAtLastSent >= p.maxDatagramSize {
		return 0
	}
	diff := 1e9 * uint64(p.maxDatagramSize-p.budgetAtLastSent)
	bw := uint64(rate / bytesPerSecond)
	// We might need to round up this value.
	// Otherwise, we might have a budget (slightly) smaller than the datagram size when the timer expires.
	d := (diff-1)/bw + 1
	delay := max(minPacingDelay, time.Duration(d)*time.Nanosecond)
	if p.budgetAtLastSent == 0 {
		p.cachedDelayRate = rate
		p.cachedPacketDelay = monotime.Time(delay)
	}
	return p.lastSentTime.Add(delay)
}

func (p *pacer) SetMaxDatagramSize(s protocol.ByteCount) {
	p.maxDatagramSize = s
	p.minBurst = maxBurstSizePackets * s
	p.lastRate = 0
	p.cachedMaxBurst = p.minBurst
	p.cachedBudgetTime = 0
	p.cachedDelayRate = 0
	p.cachedPacketDelay = 0
	if p.budgetAtLastSent > p.minBurst {
		p.fastBudgetTime = invalidMonotime
	}
}
