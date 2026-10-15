package congestion

// src from https://quiche.googlesource.com/quiche.git/+/66dea072431f94095dfc3dd2743cb94ef365f7ef/quic/core/congestion_control/bbr_sender.cc

import (
	"math"
	"math/bits"
	"math/rand"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

const (
	// Default initial rtt used before any samples are received.
	InitialRtt = 100 * time.Millisecond

	// Constants based on TCP defaults.
	// The minimum CWND to ensure delayed acks don't reduce bandwidth measurements.
	// Does not inflate the pacing rate.
	DefaultMinimumCongestionWindow = 4 * protocol.ByteCount(protocol.InitialPacketSize)

	// The gain used for the STARTUP, equal to 2/ln(2).
	DefaultHighGain float64 = 2.885

	// The gain used in STARTUP after loss has been detected.
	// 1.5 is enough to allow for 25% exogenous loss and still observe a 25% growth
	// in measured bandwidth.
	StartupAfterLossGain float64 = 1.5

	// The length of the gain cycle.
	GainCycleLength = len(PacingGain)

	// The size of the bandwidth filter window, in round-trips.
	BandwidthWindowSize = GainCycleLength + 2

	// The time after which the current min_rtt value expires.
	MinRttExpiry = 10 * time.Second

	// The minimum time the connection can spend in PROBE_RTT mode.
	ProbeRttTime = time.Millisecond * 200

	// If the bandwidth does not increase by the factor of |kStartupGrowthTarget|
	// within |kRoundTripsWithoutGrowthBeforeExitingStartup| rounds, the connection
	// will exit the STARTUP mode.
	StartupGrowthTarget                         float64 = 1.25
	RoundTripsWithoutGrowthBeforeExitingStartup         = int64(3)

	// Coefficient of target congestion window to use when basing PROBE_RTT on BDP.
	ModerateProbeRttMultiplier float64 = 0.75

	// Coefficient to determine if a new RTT is sufficiently similar to min_rtt that
	// we don't need to enter PROBE_RTT.
	SimilarMinRttThreshold float64 = 1.125

	// Congestion window gain for QUIC BBR during PROBE_BW phase.
	DefaultCongestionWindowGainConst float64 = 2.0

	InfiniteRTT = time.Duration(math.MaxInt64)

	maxByteCountDivSec = protocol.ByteCount(math.MaxUint64 / uint64(time.Second))
)

// The cycle of gains used during the PROBE_BW stage.
var PacingGain = [...]float64{1.25, 0.75, 1, 1, 1, 1, 1, 1}

// Compile-time check that GainCycleLength is a power of two for bitmask indexing.
var _ [GainCycleLength & (GainCycleLength - 1)]struct{}

func bbrMinimumCongestionWindow(maxDatagramSize protocol.ByteCount) protocol.ByteCount {
	return 4 * maxDatagramSize
}

func bbrMaxCongestionWindow(maxDatagramSize protocol.ByteCount) protocol.ByteCount {
	return protocol.ByteCount(protocol.MaxOutstandingSentPackets) * maxDatagramSize
}

type bbrMode uint8

const (
	// Startup phase of the connection.
	STARTUP bbrMode = iota
	// After achieving the highest possible bandwidth during the startup, lower
	// the pacing rate in order to drain the queue.
	DRAIN
	// Cruising mode.
	PROBE_BW
	// Temporarily slow down sending in order to empty the buffer and measure
	// the real minimum RTT.
	PROBE_RTT
)

func (m bbrMode) qlogState() qlog.CongestionState {
	switch m {
	case DRAIN:
		return qlog.CongestionStateDrain
	case PROBE_BW:
		return qlog.CongestionStateProbeBW
	case PROBE_RTT:
		return qlog.CongestionStateProbeRTT
	default:
		return qlog.CongestionStateStartup
	}
}

type bbrRecoveryState uint8

const (
	// Do not limit.
	NOT_IN_RECOVERY bbrRecoveryState = iota

	// Allow an extra outstanding byte for each byte acknowledged.
	CONSERVATION

	// Allow two extra outstanding bytes for each byte acknowledged (slow
	// start).
	GROWTH
)

// BBROptions holds the BBRv1 switches that quiche gates behind reloadable flags
// and connection options (see BbrSender::SetFromConfig).
// The zero value matches quiche's defaults.
type BBROptions struct {
	// AppLimitedRecovery considers all samples taken during recovery app-limited
	// if the last sample before entering recovery was app-limited.
	// quiche: quic_bbr_app_limited_recovery.
	AppLimitedRecovery bool
	// NoBytesAckedInStartupRecovery stops growing the congestion window by the
	// acked bytes while in STARTUP and in recovery.
	// quiche: quic_bbr_no_bytes_acked_in_startup_recovery.
	NoBytesAckedInStartupRecovery bool
	// OneMSSConservation always allows at least one more packet to be sent in
	// response to an ACK during recovery.
	// quiche: quic_bbr_one_mss_conservation.
	OneMSSConservation bool

	// ExitStartupOnLoss exits STARTUP if one round has passed without bandwidth
	// growth while in recovery.
	// quiche: kLRTT.
	ExitStartupOnLoss bool
	// NumStartupRtts is the number of rounds without bandwidth growth after which
	// STARTUP is exited. Zero means RoundTripsWithoutGrowthBeforeExitingStartup.
	// quiche: k1RTT, k2RTT.
	NumStartupRtts int64
	// SlowerStartup paces at StartupAfterLossGain in STARTUP once loss has been
	// detected.
	// quiche: kBBRS.
	SlowerStartup bool
	// DrainToTarget stays in the low-gain PROBE_BW phase until bytes in flight
	// drop to the estimated BDP.
	// quiche: kBBR3.
	DrainToTarget bool
	// RateBasedStartup disables packet conservation in STARTUP.
	// quiche: kBBS1.
	RateBasedStartup bool
	// StartupRateReductionMultiplier, when non-zero, reduces the STARTUP pacing
	// rate by the bytes lost in STARTUP times this multiplier divided by the
	// congestion window. It implies RateBasedStartup.
	// quiche: kBBS4 (1), kBBS5 (2).
	StartupRateReductionMultiplier int64
	// ProbeRttBasedOnBdp uses 0.75*BDP as the PROBE_RTT congestion window
	// instead of the minimum congestion window.
	// quiche: kBBR6.
	ProbeRttBasedOnBdp bool
	// ProbeRttSkippedIfSimilarRtt skips PROBE_RTT if the connection was app-limited
	// since the last PROBE_RTT and the min RTT measured since then is within
	// 12.5% of the current min RTT.
	// quiche: kBBR7.
	ProbeRttSkippedIfSimilarRtt bool
	// ProbeRttDisabledIfAppLimited skips PROBE_RTT if the connection was
	// app-limited since the last PROBE_RTT.
	// quiche: kBBR8.
	ProbeRttDisabledIfAppLimited bool
	// FlexibleAppLimited ignores app-limited signals while there is enough data
	// in flight to observe more bandwidth.
	// quiche: kBBR9.
	FlexibleAppLimited bool
	// EnableAckAggregationDuringStartup adds the most recent ack aggregation
	// measurement to the congestion window during STARTUP.
	// quiche: kBBQ3.
	EnableAckAggregationDuringStartup bool
	// ExpireAckAggregationInStartup expires the ack aggregation filter in STARTUP
	// whenever the bandwidth grows by more than 25%.
	// quiche: kBBQ5.
	ExpireAckAggregationInStartup bool
}

// BBRSender is exported for direct type assertions from internal/ackhandler.
type BBRSender = bbrSender

type bbrSender struct {
	// Cache line 0: hottest per-packet and OnApplicationLimited fields.
	bytesInFlight               protocol.ByteCount
	congestionWindow            protocol.ByteCount
	recoveryWindow              protocol.ByteCount
	minCongestionWindow         protocol.ByteCount
	maxCongestionWindow         protocol.ByteCount
	pacingRate                  bandwidth
	minRtt                      time.Duration
	mode                        bbrMode
	recoveryState               bbrRecoveryState
	isAtFullBandwidth           bool
	exitingQuiescence           bool
	rateBasedStartup            bool
	flexibleAppLimited          bool
	probeRttBasedOnBdp          bool
	appLimitedSinceLastProbeRtt bool

	// Hot per-packet and per-ACK fields packed into the next cache lines.
	lastSendPacket               protocol.PacketNumber
	currentRoundTripEnd          protocol.PacketNumber
	roundTripCount               int64
	minRttTimestamp              monotime.Time
	minRttSinceLastProbeRtt      time.Duration
	aggregationEpochStartTime    monotime.Time
	aggregationEpochBytes        protocol.ByteCount
	pacingGain                   float64
	congestionWindowGain         float64
	lastCycleStart               monotime.Time
	lastReportedCongestionWindow protocol.ByteCount
	maxDatagramSize              protocol.ByteCount
	// Time at which PROBE_RTT has to be exited. Setting it to zero indicates
	// that the time is yet unknown as the number of packets in flight has not
	// reached the required value.
	exitProbeRttAt monotime.Time
	// qlogger is checked at the end of each ACK event.
	qlogger                qlogwriter.Recorder
	lastSampleIsAppLimited bool
	hasNonAppLimitedSample bool

	// Self-validating BDP cache: valid whenever minRtt and maxBandwidth match.
	cachedBdpMinRtt time.Duration
	cachedBdpBw     bandwidth
	cachedBdp       protocol.ByteCount

	// The ACK event in progress, see BeginAckEvent.
	ackEventTime monotime.Time
	ackEvent     bbrAckEvent

	// Pacer embedded by value to avoid pointer indirection on every sent packet.
	pacer pacer

	// Bandwidth sampler provides BBR with the bandwidth measurements at
	// individual points.
	sampler BandwidthSampler

	// The filter that tracks the maximum bandwidth over the multiple recent
	// round-trips.
	maxBandwidth WindowedFilter
	// Tracks the maximum number of bytes acked faster than the sending rate.
	maxAckHeight WindowedFilter

	// Colder fields below.
	clock    Clock
	rttStats *utils.RTTStats
	// Connection statistics: lost packets/bytes and the congestion window.
	connStats *utils.ConnectionStats
	// The initial value of the |congestion_window_|.
	initialCongestionWindow protocol.ByteCount
	// The pacing gain applied during the STARTUP phase.
	highGain float64
	// The CWND gain applied during the STARTUP phase.
	highCwndGain float64
	// The pacing gain applied during the DRAIN phase.
	drainGain float64
	// The gain used for the congestion window during PROBE_BW.  Latched from
	// quic_bbr_cwnd_gain flag.
	congestionWindowGainConst float64
	// The number of RTTs to stay in STARTUP mode.  Defaults to 3.
	numStartupRtts int64
	// Number of round-trips in PROBE_BW mode, used for determining the current
	// pacing gain cycle.
	cycleCurrentOffset int
	// Number of rounds during which there was no significant bandwidth increase.
	roundsWithoutBandwidthGain int64
	// The bandwidth compared to which the increase is measured.
	bandwidthAtLastRound bandwidth
	// Receiving acknowledgement of a packet after |end_recovery_at_| will cause
	// BBR to exit the recovery mode.  A valid packet number indicates at least
	// one loss has been detected, so it must not be reset.
	endRecoveryAt protocol.PacketNumber
	// When non-zero, decreases the rate in STARTUP by the total number of bytes
	// lost in STARTUP divided by CWND.
	startupRateReductionMultiplier int64
	// Sum of bytes lost in STARTUP.
	startupBytesLost protocol.ByteCount
	// The pacing rate last logged to qlog.
	lastLoggedPacingRate bandwidth

	// Cold flags packed together.
	exitStartupOnLoss                 bool
	probeRttRoundPassed               bool
	isAppLimitedRecovery              bool
	slowerStartup                     bool
	enableAckAggregationDuringStartup bool
	expireAckAggregationInStartup     bool
	drainToTarget                     bool
	probeRttSkippedIfSimilarRtt       bool
	probeRttDisabledIfAppLimited      bool
	appLimitedRecovery                bool
	noBytesAckedInStartupRecovery     bool
	oneMSSConservation                bool

	opts BBROptions
}

// bbrAckEvent accumulates the packets acknowledged and lost by one ACK frame,
// or lost when the loss detection timer fires, so that the model is updated
// once per event, like quiche's OnCongestionEvent.
type bbrAckEvent struct {
	// The largest acknowledged packet number, InvalidPacketNumber if none.
	lastAckedPacket protocol.PacketNumber
	bytesAcked      protocol.ByteCount
	// The largest bandwidth sample as an exact rational maxBWBytes / maxBWDelta
	// (maxBWDelta == 0 if none), deferring the 64-bit division until EndAckEvent.
	maxBWBytes protocol.ByteCount
	maxBWDelta time.Duration
	// The smallest RTT sample, 0 if none.
	minRtt time.Duration
	active bool
	// The send state of the last acknowledged packet with a valid send state.
	hasValidState            bool
	lastStateIsAppLimited    bool
	maxBandwidthIsAppLimited bool
	// The send state of the largest lost packet (untouched when no losses).
	lostStateIsValid      bool
	lostStateIsAppLimited bool
	lastLostPacket        protocol.PacketNumber
	bytesLost             protocol.ByteCount
}

func (ev *bbrAckEvent) maxBandwidth() bandwidth {
	if ev.maxBWDelta <= 0 {
		return 0
	}
	return bandwidthFromDelta(ev.maxBWBytes, ev.maxBWDelta)
}

// sampleExceedsBandwidth reports whether bandwidthFromDelta(numBytes, numDelta) > bestBW
// without performing a 64-bit division. Precondition: numDelta > 0.
func sampleExceedsBandwidth(numBytes protocol.ByteCount, numDelta time.Duration, bestBW bandwidth) bool {
	m := uint64(bestBW/bytesPerSecond) + 1
	if (uint64(numBytes) | m | uint64(numDelta)) < 1<<32 {
		return uint64(numBytes)*uint64(time.Second) >= m*uint64(numDelta)
	}
	if numBytes <= 0 {
		return false
	}
	if numBytes > maxByteCountDivSec {
		return bandwidthFromDelta(numBytes, numDelta) > bestBW
	}
	hi, lo := bits.Mul64(m, uint64(numDelta))
	return hi == 0 && uint64(numBytes)*uint64(time.Second) >= lo
}

func newBBRAckEvent() bbrAckEvent {
	return bbrAckEvent{
		lastAckedPacket: protocol.InvalidPacketNumber,
		lastLostPacket:  protocol.InvalidPacketNumber,
	}
}

var _ SendAlgorithm = &bbrSender{}

func NewBBRSender(
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	initialMaxDatagramSize protocol.ByteCount,
	reno bool,
	qlogger qlogwriter.Recorder,
	opts BBROptions,
) *bbrSender {
	// This parameter is accepted for signature compatibility with NewCubicSender.
	_ = reno

	initialCongestionWindow := 32 * initialMaxDatagramSize
	maxCongestionWindow := bbrMaxCongestionWindow(initialMaxDatagramSize)

	b := &bbrSender{
		rttStats:                  rttStats,
		connStats:                 connStats,
		mode:                      STARTUP,
		clock:                     clock,
		pacer:                     makePacer(initialMaxDatagramSize),
		maxBandwidth:              NewWindowedFilter(int64(BandwidthWindowSize), false),
		maxAckHeight:              NewWindowedFilter(int64(BandwidthWindowSize), false),
		congestionWindow:          initialCongestionWindow,
		initialCongestionWindow:   initialCongestionWindow,
		maxCongestionWindow:       maxCongestionWindow,
		minCongestionWindow:       bbrMinimumCongestionWindow(initialMaxDatagramSize),
		highGain:                  DefaultHighGain,
		highCwndGain:              DefaultHighGain,
		drainGain:                 1.0 / DefaultHighGain,
		pacingGain:                DefaultHighGain,
		congestionWindowGain:      DefaultHighGain,
		congestionWindowGainConst: DefaultCongestionWindowGainConst,
		numStartupRtts:            RoundTripsWithoutGrowthBeforeExitingStartup,
		recoveryState:             NOT_IN_RECOVERY,
		recoveryWindow:            maxCongestionWindow,
		minRttSinceLastProbeRtt:   InfiniteRTT,
		maxDatagramSize:           initialMaxDatagramSize,

		appLimitedRecovery:            opts.AppLimitedRecovery,
		noBytesAckedInStartupRecovery: opts.NoBytesAckedInStartupRecovery,
		oneMSSConservation:            opts.OneMSSConservation,

		exitStartupOnLoss:                 opts.ExitStartupOnLoss,
		slowerStartup:                     opts.SlowerStartup,
		drainToTarget:                     opts.DrainToTarget,
		rateBasedStartup:                  opts.RateBasedStartup || opts.StartupRateReductionMultiplier != 0,
		startupRateReductionMultiplier:    opts.StartupRateReductionMultiplier,
		probeRttBasedOnBdp:                opts.ProbeRttBasedOnBdp,
		probeRttSkippedIfSimilarRtt:       opts.ProbeRttSkippedIfSimilarRtt,
		probeRttDisabledIfAppLimited:      opts.ProbeRttDisabledIfAppLimited,
		flexibleAppLimited:                opts.FlexibleAppLimited,
		enableAckAggregationDuringStartup: opts.EnableAckAggregationDuringStartup,
		expireAckAggregationInStartup:     opts.ExpireAckAggregationInStartup,

		opts:    opts,
		qlogger: qlogger,

		lastSendPacket:      protocol.InvalidPacketNumber,
		currentRoundTripEnd: protocol.InvalidPacketNumber,
		endRecoveryAt:       protocol.InvalidPacketNumber,
		cachedBdpMinRtt:     -1,
		ackEvent:            newBBRAckEvent(),
	}
	b.sampler.lastSendPacket = protocol.InvalidPacketNumber
	if opts.NumStartupRtts > 0 {
		b.numStartupRtts = opts.NumStartupRtts
	}

	b.updateCongestionWindowStats()
	if b.qlogger != nil {
		b.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: b.mode.qlogState()})
	}

	return b
}

// pacingBandwidth returns the bandwidth the pacer should use.
// Before the first bandwidth sample, quiche paces using the high gain applied
// to the initial congestion window and minimum RTT.
func (b *bbrSender) pacingBandwidth() bandwidth {
	if b.pacingRate > 0 {
		// The pacer divides by the rate in bytes per second.
		return max(b.pacingRate, bytesPerSecond)
	}
	return b.initialPacingBandwidth()
}

//go:noinline
func (b *bbrSender) initialPacingBandwidth() bandwidth {
	initialRate := bandwidthFromDelta(b.initialCongestionWindow, b.GetMinRtt())
	return bandwidth(b.highGain * float64(initialRate))
}

// PacingRate returns the current pacing rate.
func (b *bbrSender) PacingRate() bandwidth {
	return b.pacingBandwidth()
}

func (b *bbrSender) TimeUntilSend() monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingBandwidth())
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	p := &b.pacer
	if now == p.lastSentTime && now != 0 && p.cachedBudgetTime == 0 {
		if p.budgetAtLastSent <= p.minBurst {
			return p.budgetAtLastSent >= b.maxDatagramSize
		}
		if b.pacingRate >= bytesPerSecond && b.pacingRate == p.lastRate {
			return min(p.cachedMaxBurst, p.budgetAtLastSent) >= b.maxDatagramSize
		}
	}
	return p.Budget(now, b.pacingBandwidth()) >= b.maxDatagramSize
}

func (b *bbrSender) OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	p := &b.pacer
	s := &b.sampler
	cs := &s.connectionStats
	rate := b.pacingRate
	length := cs.length
	entries := cs.entries

	// Fast path: retransmittable packet in steady state with room in the ring
	// buffer, either sequential or starting a fresh burst on an empty queue.
	if isRetransmittable && b.aggregationEpochStartTime != 0 &&
		rate >= bytesPerSecond && uint(length) < uint(len(entries)) &&
		((length > 0 && packetNumber == cs.firstPacket+protocol.PacketNumber(length)) ||
			(length == 0 && packetNumber != protocol.InvalidPacketNumber)) &&
		p.lastSentTime != 0 {
		cachedTime := p.cachedBudgetTime
		if cachedTime == 0 {
			delta := sentTime - p.lastSentTime
			if delta > 0 {
				// Start pacer token calculation before writing the 64-byte ring entry
				// so the multiply / 1e9 division overlaps with the ring buffer stores.
				bw := uint64(rate / bytesPerSecond)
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

				priorBytesInFlight := b.bytesInFlight
				b.lastSendPacket = packetNumber
				b.bytesInFlight = priorBytesInFlight + bytes
				s.lastSendPacket = packetNumber
				totalSent := s.totalBytesSent + bytes
				s.totalBytesSent = totalSent
				if priorBytesInFlight == 0 {
					if s.isAppLimited {
						b.exitingQuiescence = true
					}
					s.lastAckedPacketAckTime = sentTime
					s.totalBytesSentAtLastAckedPacket = totalSent
					s.lastAckedPacketSentTime = sentTime
				}
				var e *ConnectionStateOnSentPacket
				if length > 0 {
					head := cs.head
					numPresent := cs.numPresent
					e = &entries[uint(head+length)&uint(len(entries)-1)]
					cs.length = length + 1
					cs.numPresent = numPresent + 1
				} else {
					cs.firstPacket = packetNumber
					e = &entries[0]
					cs.length = 1
					cs.numPresent = 1
				}
				e.sendTime = sentTime
				e.lastAckedPacketSentTime = s.lastAckedPacketSentTime
				e.lastAckedPacketAckTime = s.lastAckedPacketAckTime
				e.totalBytesSentAtLastAckedPacket = s.totalBytesSentAtLastAckedPacket
				e.totalBytesSent = totalSent
				e.totalBytesAcked = s.totalBytesAcked
				e.size = bytes
				e.isAppLimited = s.isAppLimited
				e.present = true

				budget := p.budgetAtLastSent + added
				if budget < p.budgetAtLastSent {
					budget = protocol.MaxByteCount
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
				if bytes >= budget {
					budget = 0
				} else {
					budget -= bytes
				}
				p.budgetAtLastSent = budget
				p.lastSentTime = sentTime
				if budget <= p.minBurst && sentTime > 0 {
					p.fastBudgetTime = sentTime
				} else if p.fastBudgetTime != invalidMonotime {
					p.fastBudgetTime = invalidMonotime
				}
				return
			}
			if delta == 0 && p.budgetAtLastSent >= bytes &&
				(sentTime == p.fastBudgetTime || (rate == p.lastRate && p.budgetAtLastSent <= p.cachedMaxBurst)) {
				budget := p.budgetAtLastSent - bytes
				p.budgetAtLastSent = budget
				if budget <= p.minBurst && sentTime > 0 {
					p.fastBudgetTime = sentTime
				}
				priorBytesInFlight := b.bytesInFlight
				b.lastSendPacket = packetNumber
				b.bytesInFlight = priorBytesInFlight + bytes
				s.lastSendPacket = packetNumber
				totalSent := s.totalBytesSent + bytes
				s.totalBytesSent = totalSent
				if priorBytesInFlight == 0 {
					if s.isAppLimited {
						b.exitingQuiescence = true
					}
					s.lastAckedPacketAckTime = sentTime
					s.totalBytesSentAtLastAckedPacket = totalSent
					s.lastAckedPacketSentTime = sentTime
				}
				var e *ConnectionStateOnSentPacket
				if length > 0 {
					head := cs.head
					numPresent := cs.numPresent
					e = &entries[uint(head+length)&uint(len(entries)-1)]
					cs.length = length + 1
					cs.numPresent = numPresent + 1
				} else {
					cs.firstPacket = packetNumber
					e = &entries[0]
					cs.length = 1
					cs.numPresent = 1
				}
				e.sendTime = sentTime
				e.lastAckedPacketSentTime = s.lastAckedPacketSentTime
				e.lastAckedPacketAckTime = s.lastAckedPacketAckTime
				e.totalBytesSentAtLastAckedPacket = s.totalBytesSentAtLastAckedPacket
				e.totalBytesSent = totalSent
				e.totalBytesAcked = s.totalBytesAcked
				e.size = bytes
				e.isAppLimited = s.isAppLimited
				e.present = true
				return
			}
		} else if sentTime == cachedTime && rate == p.cachedBudgetRate {
			budget := p.cachedBudget
			p.cachedBudgetTime = 0
			if bytes >= budget {
				budget = 0
			} else {
				budget -= bytes
			}
			p.budgetAtLastSent = budget
			p.lastSentTime = sentTime
			if budget <= p.minBurst {
				p.fastBudgetTime = sentTime
			} else if p.fastBudgetTime != invalidMonotime {
				p.fastBudgetTime = invalidMonotime
			}
			priorBytesInFlight := b.bytesInFlight
			b.lastSendPacket = packetNumber
			b.bytesInFlight = priorBytesInFlight + bytes
			s.lastSendPacket = packetNumber
			totalSent := s.totalBytesSent + bytes
			s.totalBytesSent = totalSent
			if priorBytesInFlight == 0 {
				if s.isAppLimited {
					b.exitingQuiescence = true
				}
				s.lastAckedPacketAckTime = sentTime
				s.totalBytesSentAtLastAckedPacket = totalSent
				s.lastAckedPacketSentTime = sentTime
			}
			var e *ConnectionStateOnSentPacket
			if length > 0 {
				head := cs.head
				numPresent := cs.numPresent
				e = &entries[uint(head+length)&uint(len(entries)-1)]
				cs.length = length + 1
				cs.numPresent = numPresent + 1
			} else {
				cs.firstPacket = packetNumber
				e = &entries[0]
				cs.length = 1
				cs.numPresent = 1
			}
			e.sendTime = sentTime
			e.lastAckedPacketSentTime = s.lastAckedPacketSentTime
			e.lastAckedPacketAckTime = s.lastAckedPacketAckTime
			e.totalBytesSentAtLastAckedPacket = s.totalBytesSentAtLastAckedPacket
			e.totalBytesSent = totalSent
			e.totalBytesAcked = s.totalBytesAcked
			e.size = bytes
			e.isAppLimited = s.isAppLimited
			e.present = true
			return
		}
	}
	b.onPacketSentSlow(sentTime, packetNumber, bytes, isRetransmittable)
}

//go:noinline
func (b *bbrSender) onPacketSentSlow(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	if !isRetransmittable {
		b.pacer.SentPacket(sentTime, bytes, b.pacingBandwidth())
		return
	}
	b.lastSendPacket = packetNumber

	priorBytesInFlight := b.bytesInFlight
	s := &b.sampler
	s.lastSendPacket = packetNumber
	totalSent := s.totalBytesSent + bytes
	s.totalBytesSent = totalSent
	if priorBytesInFlight == 0 {
		if s.isAppLimited {
			b.exitingQuiescence = true
		}
		s.lastAckedPacketAckTime = sentTime
		s.totalBytesSentAtLastAckedPacket = totalSent
		s.lastAckedPacketSentTime = sentTime
	}
	if b.aggregationEpochStartTime == 0 {
		b.aggregationEpochStartTime = sentTime
	}

	s.connectionStats.Insert(packetNumber, sentTime, bytes, s)
	b.pacer.SentPacket(sentTime, bytes, b.pacingBandwidth())
	b.bytesInFlight = priorBytesInFlight + bytes
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	b.bytesInFlight = bytesInFlight
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount {
	if b.mode == PROBE_RTT {
		return b.probeRttCongestionWindowSlow()
	}

	if b.recoveryState != NOT_IN_RECOVERY && !(b.rateBasedStartup && b.mode == STARTUP) {
		return min(b.congestionWindow, b.recoveryWindow)
	}

	return b.congestionWindow
}

//go:noinline
func (b *bbrSender) probeRttCongestionWindowSlow() protocol.ByteCount {
	if b.probeRttBasedOnBdp {
		return b.GetTargetCongestionWindow(ModerateProbeRttMultiplier)
	}
	return b.minCongestionWindow
}

func (b *bbrSender) MaybeExitSlowStart() {
	// BBR does not use traditional slow start exit
}

// BeginAckEvent starts an ACK event: until EndAckEvent, OnPacketAcked and
// OnCongestionEvent only record the packets, and EndAckEvent updates the
// model once for all of them. Losses detected by the ACK must be reported
// before the acknowledged packets, and no other events may be reported before
// EndAckEvent.
func (b *bbrSender) BeginAckEvent(eventTime monotime.Time) {
	b.ackEvent.active = true
	b.ackEventTime = eventTime
}

func (b *bbrSender) OnPacketAcked(
	number protocol.PacketNumber,
	_ protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	eventTime monotime.Time,
) {
	if !b.ackEvent.active {
		b.onSinglePacketAcked(number, priorInFlight, eventTime)
		return
	}
	ackTime := b.ackEventTime
	s := &b.sampler
	cs := &s.connectionStats
	firstPacket := cs.firstPacket
	length := cs.length
	offset := number - firstPacket
	entries := cs.entries
	if offset < 0 || offset >= protocol.PacketNumber(length) || len(entries) == 0 {
		return
	}
	head := cs.head
	mask := uint(len(entries) - 1)
	sentPacket := &entries[uint(head+int(offset))&mask]
	if !sentPacket.present {
		return
	}

	size := sentPacket.size
	sendTime := sentPacket.sendTime
	lastAckedSentTime := sentPacket.lastAckedPacketSentTime
	lastAckedAckTime := sentPacket.lastAckedPacketAckTime
	sentTotalBytes := sentPacket.totalBytesSent
	sentTotalBytesAtLastAcked := sentPacket.totalBytesSentAtLastAckedPacket
	sentTotalBytesAcked := sentPacket.totalBytesAcked
	isAppLimited := sentPacket.isAppLimited

	totalAcked := s.totalBytesAcked + size
	ev := &b.ackEvent

	sentPacket.present = false
	numPresent := cs.numPresent - 1
	cs.numPresent = numPresent
	if offset == 0 {
		if numPresent == 0 {
			cs.head = 0
			cs.length = 0
		} else {
			cs.head = int(uint(head+1) & mask)
			newLen := length - 1
			cs.length = newLen
			cs.firstPacket = firstPacket + 1
			if numPresent != newLen {
				cs.advanceFront()
			}
		}
	}

	s.totalBytesAcked = totalAcked
	s.totalBytesSentAtLastAckedPacket = sentTotalBytes
	s.lastAckedPacketSentTime = sendTime
	s.lastAckedPacketAckTime = ackTime
	if s.isAppLimited && number > s.endOfAppLimitedPhase {
		s.isAppLimited = false
	}

	if size >= b.bytesInFlight {
		b.bytesInFlight = 0
	} else {
		b.bytesInFlight -= size
	}

	firstInEvent := ev.lastAckedPacket == protocol.InvalidPacketNumber
	if firstInEvent {
		ev.bytesAcked = size
		ev.lastAckedPacket = number
	} else {
		ev.bytesAcked += size
		if number > ev.lastAckedPacket {
			ev.lastAckedPacket = number
		}
	}

	if lastAckedSentTime == 0 || ackTime <= lastAckedAckTime {
		return
	}

	ev.hasValidState = true
	ev.lastStateIsAppLimited = isAppLimited
	if rtt := ackTime.Sub(sendTime); rtt > 0 && (firstInEvent || ev.minRtt == 0 || rtt < ev.minRtt) {
		ev.minRtt = rtt
	}

	// Find the packet's rate as an exact rational numBytes/numDelta without
	// executing a 64-bit UDIV. The single UDIV (if needed) is deferred to EndAckEvent.
	ackBytes := totalAcked - sentTotalBytesAcked
	ackDelta := ackTime.Sub(lastAckedAckTime)
	numBytes := ackBytes
	numDelta := ackDelta
	if sendTime > lastAckedSentTime {
		sendBytes := sentTotalBytes - sentTotalBytesAtLastAcked
		sendDelta := sendTime.Sub(lastAckedSentTime)
		if (uint64(sendBytes) | uint64(ackBytes) | uint64(sendDelta) | uint64(ackDelta)) < 1<<32 {
			if uint64(sendBytes)*uint64(ackDelta) <= uint64(ackBytes)*uint64(sendDelta) {
				numBytes = sendBytes
				numDelta = sendDelta
			}
		} else {
			sHi, sLo := bits.Mul64(uint64(sendBytes), uint64(ackDelta))
			aHi, aLo := bits.Mul64(uint64(ackBytes), uint64(sendDelta))
			if sHi < aHi || (sHi == aHi && sLo <= aLo) {
				numBytes = sendBytes
				numDelta = sendDelta
			}
		}
	}

	if firstInEvent || ev.maxBWDelta == 0 {
		// Accept as positive bandwidth iff floor(numBytes*1e9/numDelta) >= 1.
		// When numDelta < 1<<29 (~537ms < 1s), any numBytes >= 1 guarantees >= 1 B/s.
		if numBytes > 0 && (uint64(numDelta) < 1<<29 || numBytes > maxByteCountDivSec || uint64(numBytes)*uint64(time.Second) >= uint64(numDelta)) {
			ev.maxBWBytes = numBytes
			ev.maxBWDelta = numDelta
			ev.maxBandwidthIsAppLimited = isAppLimited
		}
		return
	}

	// Compare numBytes/numDelta > ev.maxBWBytes/ev.maxBWDelta via cross-multiplication.
	bestN := ev.maxBWBytes
	bestD := ev.maxBWDelta
	var greater bool
	if (uint64(numBytes) | uint64(bestN) | uint64(numDelta) | uint64(bestD)) < 1<<32 {
		greater = uint64(numBytes)*uint64(bestD) > uint64(bestN)*uint64(numDelta)
	} else {
		nHi, nLo := bits.Mul64(uint64(numBytes), uint64(bestD))
		bHi, bLo := bits.Mul64(uint64(bestN), uint64(numDelta))
		greater = nHi > bHi || (nHi == bHi && nLo > bLo)
	}
	if !greater {
		return
	}
	if isAppLimited == ev.maxBandwidthIsAppLimited || bandwidthFromDelta(numBytes, numDelta) > bandwidthFromDelta(bestN, bestD) {
		ev.maxBWBytes = numBytes
		ev.maxBWDelta = numDelta
		ev.maxBandwidthIsAppLimited = isAppLimited
	}
}

//go:noinline
func (b *bbrSender) onSinglePacketAcked(number protocol.PacketNumber, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	// An ACK outside of an ACK event is an event of its own.
	if eventTime.IsZero() {
		eventTime = b.clock.Now()
	}
	b.ackEvent.active = true
	b.ackEventTime = eventTime
	b.OnPacketAcked(number, 0, priorInFlight, eventTime)
	b.EndAckEvent(priorInFlight, eventTime)
}

// EndAckEvent ends the event started by BeginAckEvent, and updates the model
// in the same order as quiche's BbrSender::OnCongestionEvent.
func (b *bbrSender) EndAckEvent(priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	ev := &b.ackEvent
	lastAckedPacket := ev.lastAckedPacket
	if lastAckedPacket == protocol.InvalidPacketNumber {
		if ev.bytesLost > 0 {
			b.onLossOnlyEvent(priorInFlight, eventTime)
		}
		*ev = newBBRAckEvent()
		return
	}
	// Fast path for steady-state PROBE_BW and waiting-to-drain PROBE_RTT ACK
	// events with no losses, no recovery, no qlogger, and no bandwidth/minRtt/cwnd
	// transitions. Zero calls and zero 64-bit divisions on the hot path; falls back
	// without mutating any fields whenever any precondition is not satisfied.
	if ev.bytesLost == 0 && ev.lastLostPacket == protocol.InvalidPacketNumber &&
		b.recoveryState == NOT_IN_RECOVERY && b.qlogger == nil &&
		ev.hasValidState && !b.exitingQuiescence && b.isAtFullBandwidth {
		minRtt := b.minRtt
		mode := b.mode
		if minRtt > 0 && mode >= PROBE_BW {
			sampleRtt := ev.minRtt
			if sampleRtt <= 0 || (sampleRtt >= minRtt && eventTime.Sub(b.minRttTimestamp) <= MinRttExpiry) {
				roundStart := lastAckedPacket > b.currentRoundTripEnd
				rtc := b.roundTripCount
				if roundStart {
					rtc++
				}
				bestBW := bandwidth(b.maxBandwidth.estimates[0].sample)
				bwOK := false
				needsBWReset := false
				if numDelta := ev.maxBWDelta; numDelta > 0 {
					numBytes := ev.maxBWBytes
					if ev.maxBandwidthIsAppLimited {
						// App-limited samples are ignored iff sample <= bestBW.
						m := uint64(bestBW/bytesPerSecond) + 1
						if (uint64(numBytes)|m|uint64(numDelta)) < 1<<32 &&
							uint64(numBytes)*uint64(time.Second) < m*uint64(numDelta) {
							bwOK = true
						}
					} else if bestBW&7 == 0 {
						q := uint64(bestBW >> 3)
						if (uint64(numBytes) | q | uint64(numDelta)) < 1<<32 {
							p := uint64(numBytes) * uint64(time.Second)
							l := q * uint64(numDelta)
							if p >= l {
								if p-l < uint64(numDelta) {
									// Exact equality: maxBW == bestBW.
									bwOK = true
									if b.maxBandwidth.estimates[0].time != rtc || rtc == 0 {
										needsBWReset = true
									}
								}
							} else if b.maxBandwidth.estimates[0].time == rtc &&
								b.maxBandwidth.estimates[2].time == rtc &&
								b.maxBandwidth.estimates[2].sample == int64(bestBW) && rtc != 0 {
								// Same round after a Reset: any sample < bestBW is a no-op.
								bwOK = true
							}
						}
					}
				} else if !ev.maxBandwidthIsAppLimited && bestBW == 0 && b.maxBandwidth.estimates[0].time == rtc && rtc != 0 {
					bwOK = true
				}

				if bwOK {
					aggBytes := b.aggregationEpochBytes
					aggOK := false
					if d := eventTime.Sub(b.aggregationEpochStartTime); d > 0 && bestBW > 0 {
						bw := uint64(bestBW / bytesPerSecond)
						if (bw | uint64(d) | uint64(aggBytes)) < 1<<32 {
							aggOK = bw*uint64(d) >= uint64(aggBytes)*uint64(time.Second)
						}
					} else if aggBytes <= 0 {
						aggOK = true
					}

					if aggOK {
						if mode == PROBE_BW {
							if b.pacingGain >= 1.0 && eventTime.Sub(b.lastCycleStart) <= minRtt &&
								minRtt == b.cachedBdpMinRtt && bestBW == b.cachedBdpBw {
								bdp := b.cachedBdp
								var targetWindow protocol.ByteCount
								if b.congestionWindowGain == 2.0 && bdp <= 1<<52 {
									targetWindow = bdp << 1
								} else {
									targetWindow = protocol.ByteCount(b.congestionWindowGain * float64(bdp))
								}
								if targetWindow == 0 {
									targetWindow = protocol.ByteCount(b.congestionWindowGain * float64(b.initialCongestionWindow))
								}
								if targetWindow < b.minCongestionWindow {
									targetWindow = b.minCongestionWindow
								}
								bytesAcked := ev.bytesAcked
								targetWindow += protocol.ByteCount(b.maxAckHeight.estimates[0].sample)
								newCwnd := min(targetWindow, b.congestionWindow+bytesAcked)
								newCwnd = max(newCwnd, b.minCongestionWindow)
								newCwnd = min(newCwnd, b.maxCongestionWindow)
								if newCwnd == b.lastReportedCongestionWindow {
									if roundStart {
										b.currentRoundTripEnd = b.lastSendPacket
										b.roundTripCount = rtc
									}
									appLimited := ev.lastStateIsAppLimited
									b.lastSampleIsAppLimited = appLimited
									if !appLimited {
										b.hasNonAppLimitedSample = true
									}
									if needsBWReset {
										s := Sample{sample: int64(bestBW), time: rtc}
										b.maxBandwidth.estimates[0] = s
										b.maxBandwidth.estimates[1] = s
										b.maxBandwidth.estimates[2] = s
									}
									if sampleRtt > 0 && sampleRtt < b.minRttSinceLastProbeRtt {
										b.minRttSinceLastProbeRtt = sampleRtt
									}
									b.aggregationEpochBytes = bytesAcked
									b.aggregationEpochStartTime = eventTime
									if bestBW > 0 {
										if pg := b.pacingGain; pg == 1.0 && bestBW <= 1<<53 {
											if b.pacingRate != bestBW {
												b.pacingRate = bestBW
											}
										} else {
											b.pacingRate = bandwidth(pg * float64(bestBW))
										}
									}
									b.congestionWindow = newCwnd
									ev.lastAckedPacket = protocol.InvalidPacketNumber
									ev.bytesAcked = 0
									ev.maxBWBytes = 0
									ev.maxBWDelta = 0
									ev.minRtt = 0
									ev.active = false
									ev.hasValidState = false
									ev.lastStateIsAppLimited = false
									ev.maxBandwidthIsAppLimited = false
									return
								}
							}
						} else { // PROBE_RTT
							if !b.probeRttBasedOnBdp && b.exitProbeRttAt == 0 &&
								b.bytesInFlight >= b.minCongestionWindow+b.maxDatagramSize &&
								b.minCongestionWindow == b.lastReportedCongestionWindow {
								if roundStart {
									b.currentRoundTripEnd = b.lastSendPacket
									b.roundTripCount = rtc
								}
								appLimited := ev.lastStateIsAppLimited
								b.lastSampleIsAppLimited = appLimited
								if !appLimited {
									b.hasNonAppLimitedSample = true
								}
								if needsBWReset {
									s := Sample{sample: int64(bestBW), time: rtc}
									b.maxBandwidth.estimates[0] = s
									b.maxBandwidth.estimates[1] = s
									b.maxBandwidth.estimates[2] = s
								}
								if sampleRtt > 0 && sampleRtt < b.minRttSinceLastProbeRtt {
									b.minRttSinceLastProbeRtt = sampleRtt
								}
								b.aggregationEpochBytes = ev.bytesAcked
								b.aggregationEpochStartTime = eventTime
								if !b.sampler.isAppLimited {
									b.sampler.isAppLimited = true
								}
								b.sampler.endOfAppLimitedPhase = b.sampler.lastSendPacket
								if bestBW > 0 {
									if pg := b.pacingGain; pg == 1.0 && bestBW <= 1<<53 {
										if b.pacingRate != bestBW {
											b.pacingRate = bestBW
										}
									} else {
										b.pacingRate = bandwidth(pg * float64(bestBW))
									}
								}
								ev.lastAckedPacket = protocol.InvalidPacketNumber
								ev.bytesAcked = 0
								ev.maxBWBytes = 0
								ev.maxBWDelta = 0
								ev.minRtt = 0
								ev.active = false
								ev.hasValidState = false
								ev.lastStateIsAppLimited = false
								ev.maxBandwidthIsAppLimited = false
								return
							}
						}
					}
				}
			}
		}
	}
	b.endAckEventSlow(priorInFlight, eventTime)
}

//go:noinline
func (b *bbrSender) endAckEventSlow(priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	ev := &b.ackEvent
	lastAckedPacket := ev.lastAckedPacket
	bytesAcked := ev.bytesAcked
	bytesLost := ev.bytesLost
	hasLosses := bytesLost > 0

	// Advance round trip counter first, so that maxBandwidth and maxAckHeight
	// are stamped with the correct (already-incremented) roundTripCount.
	isRoundStart := false
	if lastAckedPacket > b.currentRoundTripEnd {
		b.currentRoundTripEnd = b.lastSendPacket
		b.roundTripCount++
		isRoundStart = true
	}
	if hasLosses || b.recoveryState != NOT_IN_RECOVERY {
		b.UpdateRecoveryState(lastAckedPacket, hasLosses, isRoundStart)
	}

	minRttExpired := false
	if ev.hasValidState {
		appLimited := ev.lastStateIsAppLimited
		b.lastSampleIsAppLimited = appLimited
		if !appLimited {
			b.hasNonAppLimitedSample = true
		}
		bestBW := bandwidth(b.maxBandwidth.estimates[0].sample)
		rtc := b.roundTripCount
		if ev.maxBWDelta == 0 {
			if !ev.maxBandwidthIsAppLimited {
				if bestBW != 0 || b.maxBandwidth.estimates[0].time != rtc || rtc == 0 {
					b.maxBandwidth.updateMax(0, rtc)
				}
			}
		} else if ev.maxBandwidthIsAppLimited {
			if sampleExceedsBandwidth(ev.maxBWBytes, ev.maxBWDelta, bestBW) {
				b.maxBandwidth.updateMax(int64(bandwidthFromDelta(ev.maxBWBytes, ev.maxBWDelta)), rtc)
			}
		} else {
			numBytes := ev.maxBWBytes
			numDelta := ev.maxBWDelta
			q := uint64(bestBW >> 3)
			if bestBW&7 == 0 && (uint64(numBytes)|q|uint64(numDelta)) < 1<<32 {
				p := uint64(numBytes) * uint64(time.Second)
				l := q * uint64(numDelta)
				if p >= l && p-l < uint64(numDelta) {
					// Exact equality: maxBW == bestBW, no 64-bit UDIV needed.
					if b.maxBandwidth.estimates[0].time != rtc || rtc == 0 {
						s := Sample{sample: int64(bestBW), time: rtc}
						b.maxBandwidth.estimates[0] = s
						b.maxBandwidth.estimates[1] = s
						b.maxBandwidth.estimates[2] = s
					}
				} else if p < l && b.maxBandwidth.estimates[0].time == rtc &&
					b.maxBandwidth.estimates[2].time == rtc &&
					b.maxBandwidth.estimates[2].sample == int64(bestBW) && rtc != 0 {
					// Same round after a Reset: any sample < bestBW is a no-op.
				} else {
					maxBW := bandwidthFromDelta(numBytes, numDelta)
					if b.maxBandwidth.estimates[0].time == 0 || int64(maxBW) >= int64(bestBW) || (rtc-b.maxBandwidth.estimates[2].time) > b.maxBandwidth.windowLength {
						s := Sample{sample: int64(maxBW), time: rtc}
						b.maxBandwidth.estimates[0] = s
						b.maxBandwidth.estimates[1] = s
						b.maxBandwidth.estimates[2] = s
					} else {
						b.maxBandwidth.updateMaxSlow(int64(maxBW), rtc)
					}
				}
			} else {
				maxBW := bandwidthFromDelta(numBytes, numDelta)
				if int64(maxBW) != int64(bestBW) || b.maxBandwidth.estimates[0].time != rtc || rtc == 0 {
					if b.maxBandwidth.estimates[0].time == 0 || int64(maxBW) >= int64(bestBW) || (rtc-b.maxBandwidth.estimates[2].time) > b.maxBandwidth.windowLength {
						s := Sample{sample: int64(maxBW), time: rtc}
						b.maxBandwidth.estimates[0] = s
						b.maxBandwidth.estimates[1] = s
						b.maxBandwidth.estimates[2] = s
					} else {
						b.maxBandwidth.updateMaxSlow(int64(maxBW), rtc)
					}
				}
			}
		}
		if sampleRtt := ev.minRtt; sampleRtt > 0 {
			if sampleRtt < b.minRttSinceLastProbeRtt {
				b.minRttSinceLastProbeRtt = sampleRtt
			}
			if b.minRtt > 0 {
				if eventTime.Sub(b.minRttTimestamp) > MinRttExpiry {
					minRttExpired = b.updateMinRttSlow(eventTime, sampleRtt, true)
				} else if sampleRtt < b.minRtt {
					minRttExpired = b.updateMinRttSlow(eventTime, sampleRtt, false)
				}
			} else {
				minRttExpired = b.updateMinRttSlow(eventTime, sampleRtt, false)
			}
		}
	}

	// Inline fast path of UpdateAckAggregationBytes: avoid the 1e9 division when
	// resetting the epoch (aggregationEpochBytes <= expectedAckedBytes), and
	// avoid UMULH when bw and duration both fit in 32 bits.
	var excessAcked protocol.ByteCount
	bwEstimate := bandwidth(b.maxBandwidth.estimates[0].sample)
	if d := eventTime.Sub(b.aggregationEpochStartTime); d > 0 && bwEstimate > 0 {
		bw := uint64(bwEstimate / bytesPerSecond)
		aggBytes := b.aggregationEpochBytes
		if (bw | uint64(d) | uint64(aggBytes)) < 1<<32 {
			prod := bw * uint64(d)
			if prod >= uint64(aggBytes)*uint64(time.Second) {
				b.aggregationEpochBytes = bytesAcked
				b.aggregationEpochStartTime = eventTime
			} else {
				excessAcked = b.recordAckAggregation(protocol.ByteCount(prod/uint64(time.Second)), bytesAcked)
			}
		} else {
			hi, lo := bits.Mul64(bw, uint64(d))
			if hi != 0 || (aggBytes >= 0 && aggBytes <= maxByteCountDivSec && lo >= uint64(aggBytes)*uint64(time.Second)) {
				b.aggregationEpochBytes = bytesAcked
				b.aggregationEpochStartTime = eventTime
			} else {
				excessAcked = b.recordAckAggregation(protocol.ByteCount(lo/uint64(time.Second)), bytesAcked)
			}
		}
	} else if b.aggregationEpochBytes <= 0 {
		b.aggregationEpochBytes = bytesAcked
		b.aggregationEpochStartTime = eventTime
	} else {
		excessAcked = b.recordAckAggregation(0, bytesAcked)
	}

	// Phase-specific updates
	if b.mode == PROBE_BW {
		if b.pacingGain == 1.0 && b.minRtt > 0 {
			if eventTime.Sub(b.lastCycleStart) > b.minRtt {
				b.cycleCurrentOffset = (b.cycleCurrentOffset + 1) & (GainCycleLength - 1)
				b.lastCycleStart = eventTime
				b.pacingGain = PacingGain[b.cycleCurrentOffset]
			}
		} else if b.pacingGain < 1.0 || b.minRtt <= 0 || eventTime.Sub(b.lastCycleStart) > b.minRtt {
			b.UpdateGainCyclePhase(eventTime, priorInFlight, hasLosses)
		}
	}

	if isRoundStart && !b.isAtFullBandwidth {
		b.CheckIfFullBandwidthReached()
	}

	if (b.mode == STARTUP && b.isAtFullBandwidth) || b.mode == DRAIN {
		b.MaybeExitStartupOrDrain(eventTime)
	}

	if minRttExpired || b.mode == PROBE_RTT {
		b.MaybeEnterOrExitProbeRtt(eventTime, isRoundStart, minRttExpired)
	} else if b.exitingQuiescence {
		b.exitingQuiescence = false
	}

	// Recalculate pacing rate (inline PROBE_BW fast path).
	bwEstimate = bandwidth(b.maxBandwidth.estimates[0].sample)
	if bwEstimate > 0 {
		if b.isAtFullBandwidth {
			if pg := b.pacingGain; pg == 1.0 && bwEstimate <= 1<<53 {
				b.pacingRate = bwEstimate
			} else {
				b.pacingRate = bandwidth(pg * float64(bwEstimate))
			}
		} else {
			b.calculateStartupPacingRate(bwEstimate)
		}
	}

	// Recalculate congestion window (inline fast path using cached BDP).
	var effCwnd protocol.ByteCount
	if b.mode != PROBE_RTT {
		bdp := b.bdp()
		var targetWindow protocol.ByteCount
		if b.congestionWindowGain == 2.0 && bdp <= 1<<52 {
			targetWindow = bdp << 1
		} else {
			targetWindow = protocol.ByteCount(b.congestionWindowGain * float64(bdp))
		}
		if targetWindow == 0 {
			targetWindow = protocol.ByteCount(b.congestionWindowGain * float64(b.initialCongestionWindow))
		}
		if targetWindow < b.minCongestionWindow {
			targetWindow = b.minCongestionWindow
		}
		cwnd := b.congestionWindow
		if b.isAtFullBandwidth {
			targetWindow += protocol.ByteCount(b.maxAckHeight.estimates[0].sample)
			cwnd = min(targetWindow, cwnd+bytesAcked)
		} else {
			if b.enableAckAggregationDuringStartup {
				targetWindow += excessAcked
			}
			if (!b.noBytesAckedInStartupRecovery || b.recoveryState == NOT_IN_RECOVERY) &&
				(cwnd < targetWindow || b.sampler.totalBytesAcked < b.initialCongestionWindow) {
				cwnd += bytesAcked
			}
		}
		cwnd = max(cwnd, b.minCongestionWindow)
		cwnd = min(cwnd, b.maxCongestionWindow)
		b.congestionWindow = cwnd
		effCwnd = cwnd
		if b.recoveryState != NOT_IN_RECOVERY && !(b.rateBasedStartup && b.mode == STARTUP) {
			b.updateRecoveryWindow(bytesAcked, bytesLost)
			effCwnd = min(cwnd, b.recoveryWindow)
		}
	} else {
		if b.recoveryState != NOT_IN_RECOVERY {
			b.updateRecoveryWindow(bytesAcked, bytesLost)
		}
		effCwnd = b.probeRttCongestionWindowSlow()
	}

	*ev = newBBRAckEvent()

	if effCwnd != b.lastReportedCongestionWindow {
		b.storeCongestionWindowStats(effCwnd)
	}

	if b.qlogger != nil {
		b.qlogPacingRate()
	}
}

// onLossOnlyEvent updates the model for an event without acknowledged packets,
// e.g. losses detected by the loss detection timer. Like quiche's
// OnCongestionEvent with empty acked_packets, it neither starts a round trip nor
// changes the recovery state, and uses the send state of the largest lost packet.
//
//go:noinline
func (b *bbrSender) onLossOnlyEvent(priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	ev := &b.ackEvent
	if ev.lostStateIsValid {
		b.lastSampleIsAppLimited = ev.lostStateIsAppLimited
		if !ev.lostStateIsAppLimited {
			b.hasNonAppLimitedSample = true
		}
	}
	if b.mode == PROBE_BW {
		b.UpdateGainCyclePhase(eventTime, priorInFlight, true)
	}
	b.MaybeExitStartupOrDrain(eventTime)
	b.MaybeEnterOrExitProbeRtt(eventTime, false, false)
	b.CalculatePacingRate()
	b.CalculateCongestionWindow(0, 0)
	b.CalculateRecoveryWindow(0, ev.bytesLost)
	b.updateCongestionWindowStats()
	if b.qlogger != nil {
		b.qlogPacingRate()
	}
}

// qlogPacingRate logs the pacing rate when it changes.
//
//go:noinline
func (b *bbrSender) qlogPacingRate() {
	if rate := b.pacingBandwidth(); rate != b.lastLoggedPacingRate {
		b.lastLoggedPacingRate = rate
		b.qlogger.RecordEvent(qlog.BBRPacingRateUpdated{PacingRate: uint64(rate)})
	}
}

func (b *bbrSender) OnCongestionEvent(number protocol.PacketNumber) {
	priorInFlight := b.bytesInFlight
	sendState := b.sampler.OnPacketLost(number)
	if !sendState.isValid {
		return
	}
	lostBytes := sendState.size
	// The ackhandler counts packets declared lost before calling us. Only
	// obsolete packets that the sampler no longer tracks arrive here otherwise.
	b.onBytesRemovedFromFlight(lostBytes)
	if b.mode == STARTUP && b.startupRateReductionMultiplier != 0 {
		b.startupBytesLost += lostBytes
	}

	if b.ackEvent.active {
		b.recordLostPacket(number, lostBytes, &sendState)
		return
	}
	// A loss outside of an event is an event of its own.
	b.ackEvent.active = true
	b.ackEventTime = b.clock.Now()
	b.recordLostPacket(number, lostBytes, &sendState)
	b.EndAckEvent(priorInFlight, b.ackEventTime)
}

// OnECNCongestionEvent is a no-op: like quiche's BBRv1, the sender doesn't
// react to ECN-CE marks, and CE marks aren't packet losses. The sent packet
// handler doesn't mark packets as ECN-capable when it uses the BBR sender.
func (b *bbrSender) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}

func (b *bbrSender) recordLostPacket(number protocol.PacketNumber, lostBytes protocol.ByteCount, sendState *SendTimeState) {
	ev := &b.ackEvent
	ev.bytesLost += lostBytes
	// Losses are reported in increasing packet number order.
	if number > ev.lastLostPacket {
		ev.lastLostPacket = number
		ev.lostStateIsValid = sendState.isValid
		ev.lostStateIsAppLimited = sendState.isAppLimited
	}
}

// updateCongestionWindowStats publishes the effective congestion window,
// i.e. taking the recovery window and PROBE_RTT into account.
// It skips the atomic store when the window hasn't changed, since this runs for every acked packet.
func (b *bbrSender) updateCongestionWindowStats() {
	cwnd := b.GetCongestionWindow()
	if cwnd == b.lastReportedCongestionWindow {
		return
	}
	b.storeCongestionWindowStats(cwnd)
}

//go:noinline
func (b *bbrSender) storeCongestionWindowStats(cwnd protocol.ByteCount) {
	b.lastReportedCongestionWindow = cwnd
	b.connStats.CongestionWindow.Store(uint64(cwnd))
}

// OnSpuriousLoss is a no-op: like quiche's BBRv1, the sender doesn't undo the
// recovery state when a loss turns out to be spurious.
func (b *bbrSender) OnSpuriousLoss(protocol.PacketNumber) {}

// RemoveObsoletePackets stops tracking packets below leastUnacked, like
// quiche's BandwidthSampler::RemoveObsoletePackets. These packets were
// neither acknowledged nor declared lost, e.g. because their packet number
// space was dropped. Bytes in flight are updated by the next call that
// passes them in.
func (b *bbrSender) RemoveObsoletePackets(leastUnacked protocol.PacketNumber) {
	b.sampler.RemoveObsoletePackets(leastUnacked)
}

// Options returns the options the sender was created with.
func (b *bbrSender) Options() BBROptions {
	return b.opts
}

func (b *bbrSender) OnApplicationLimited() {
	mode := b.mode
	if mode != PROBE_RTT && b.recoveryState == NOT_IN_RECOVERY {
		if b.bytesInFlight >= b.congestionWindow {
			return
		}
	} else {
		var cwnd protocol.ByteCount
		if mode != PROBE_RTT {
			cwnd = b.congestionWindow
			if !(b.rateBasedStartup && mode == STARTUP) && b.recoveryWindow < cwnd {
				cwnd = b.recoveryWindow
			}
		} else {
			cwnd = b.minCongestionWindow
			if b.probeRttBasedOnBdp {
				bdp := b.cachedBdp
				bw := bandwidth(b.maxBandwidth.estimates[0].sample)
				if b.minRtt != b.cachedBdpMinRtt || bw != b.cachedBdpBw {
					if bw == 0 {
						bdp = 0
					} else {
						minRtt := b.minRtt
						if minRtt <= 0 {
							if rtt := b.rttStats.SmoothedRTT(); rtt > 0 {
								minRtt = rtt
							} else {
								minRtt = InitialRtt
							}
						}
						bdp = protocol.ByteCount(minRtt) * protocol.ByteCount(bw/bytesPerSecond) / protocol.ByteCount(time.Second)
						b.cachedBdpMinRtt = minRtt
						b.cachedBdpBw = bw
						b.cachedBdp = bdp
					}
				}
				var target protocol.ByteCount
				if uint64(bdp) <= 1<<52 {
					target = (bdp + bdp<<1) >> 2
				} else {
					target = protocol.ByteCount(ModerateProbeRttMultiplier * float64(bdp))
				}
				if target == 0 {
					initCwnd := b.initialCongestionWindow
					if uint64(initCwnd) <= 1<<52 {
						target = (initCwnd + initCwnd<<1) >> 2
					} else {
						target = protocol.ByteCount(ModerateProbeRttMultiplier * float64(initCwnd))
					}
				}
				if target > cwnd {
					cwnd = target
				}
			}
		}
		if b.bytesInFlight >= cwnd {
			return
		}
	}
	if !b.flexibleAppLimited {
		b.appLimitedSinceLastProbeRtt = true
		b.sampler.isAppLimited = true
		b.sampler.endOfAppLimitedPhase = b.sampler.lastSendPacket
		return
	}
	bdp := b.cachedBdp
	bw := bandwidth(b.maxBandwidth.estimates[0].sample)
	if b.minRtt != b.cachedBdpMinRtt || bw != b.cachedBdpBw {
		if bw == 0 {
			bdp = 0
		} else {
			minRtt := b.minRtt
			if minRtt <= 0 {
				if rtt := b.rttStats.SmoothedRTT(); rtt > 0 {
					minRtt = rtt
				} else {
					minRtt = InitialRtt
				}
			}
			bdp = protocol.ByteCount(minRtt) * protocol.ByteCount(bw/bytesPerSecond) / protocol.ByteCount(time.Second)
			b.cachedBdpMinRtt = minRtt
			b.cachedBdpBw = bw
			b.cachedBdp = bdp
		}
	}
	var target protocol.ByteCount
	if mode == STARTUP {
		if uint64(bdp-1) < 1<<52 {
			target = bdp + bdp>>1
		} else {
			target = protocol.ByteCount(1.5 * float64(bdp))
			if target == 0 {
				initCwnd := b.initialCongestionWindow
				if uint64(initCwnd) <= 1<<52 {
					target = initCwnd + initCwnd>>1
				} else {
					target = protocol.ByteCount(1.5 * float64(initCwnd))
				}
			}
		}
	} else {
		gain := 1.1
		if b.pacingGain > 1 {
			gain = b.pacingGain
		}
		target = protocol.ByteCount(gain * float64(bdp))
		if target == 0 {
			target = protocol.ByteCount(gain * float64(b.initialCongestionWindow))
		}
	}
	if target < b.minCongestionWindow {
		target = b.minCongestionWindow
	}
	if b.bytesInFlight >= target {
		return
	}

	b.appLimitedSinceLastProbeRtt = true
	b.sampler.isAppLimited = true
	b.sampler.endOfAppLimitedPhase = b.sampler.lastSendPacket
}

func (b *bbrSender) onBytesRemovedFromFlight(bytes protocol.ByteCount) {
	if bytes >= b.bytesInFlight {
		b.bytesInFlight = 0
		return
	}
	b.bytesInFlight -= bytes
}

func (b *bbrSender) SetMaxDatagramSize(size protocol.ByteCount) {
	cwndIsInitial := b.congestionWindow == b.initialCongestionWindow
	cwndIsMin := b.congestionWindow == b.minCongestionWindow
	recoveryWindowIsMax := b.recoveryWindow == b.maxCongestionWindow
	recoveryWindowIsMin := b.recoveryWindow == b.minCongestionWindow

	b.maxDatagramSize = size
	b.initialCongestionWindow = 32 * size
	b.maxCongestionWindow = bbrMaxCongestionWindow(size)
	b.minCongestionWindow = bbrMinimumCongestionWindow(size)

	if cwndIsInitial {
		b.congestionWindow = b.initialCongestionWindow
	} else if cwndIsMin {
		b.congestionWindow = b.minCongestionWindow
	} else {
		b.congestionWindow = min(b.congestionWindow, b.maxCongestionWindow)
	}

	if recoveryWindowIsMax {
		b.recoveryWindow = b.maxCongestionWindow
	} else if recoveryWindowIsMin {
		b.recoveryWindow = b.minCongestionWindow
	} else {
		b.recoveryWindow = min(b.recoveryWindow, b.maxCongestionWindow)
	}

	b.pacer.SetMaxDatagramSize(size)
	b.updateCongestionWindowStats()
}

func (b *bbrSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	// BBR does not react to retransmission timeouts
}

// Debug interface methods
func (b *bbrSender) InSlowStart() bool {
	return b.mode == STARTUP
}

func (b *bbrSender) InRecovery() bool {
	return b.recoveryState != NOT_IN_RECOVERY
}

func (b *bbrSender) BandwidthEstimate() bandwidth {
	return bandwidth(b.maxBandwidth.GetBest())
}

func (b *bbrSender) ShouldSendProbingPacket() bool {
	if b.pacingGain <= 1 {
		return false
	}
	if b.flexibleAppLimited {
		return !b.IsPipeSufficientlyFull()
	}
	return true
}

func (b *bbrSender) IsPipeSufficientlyFull() bool {
	if b.mode == STARTUP {
		return b.bytesInFlight >= b.GetTargetCongestionWindow(1.5)
	}
	if b.pacingGain > 1 {
		return b.bytesInFlight >= b.GetTargetCongestionWindow(b.pacingGain)
	}
	return b.bytesInFlight >= b.GetTargetCongestionWindow(1.1)
}

func (b *bbrSender) UpdateRoundTripCounter(lastAckedPacket protocol.PacketNumber) bool {
	// currentRoundTripEnd is InvalidPacketNumber until the first round starts.
	if lastAckedPacket > b.currentRoundTripEnd {
		b.currentRoundTripEnd = b.lastSendPacket
		b.roundTripCount++
		return true
	}
	return false
}

func (b *bbrSender) updateMinRtt(now monotime.Time, sampleRtt time.Duration) bool {
	if sampleRtt < b.minRttSinceLastProbeRtt {
		b.minRttSinceLastProbeRtt = sampleRtt
	}

	// Do not expire min_rtt if none was ever available.
	minRttExpired := b.minRtt > 0 && (now.Sub(b.minRttTimestamp) > MinRttExpiry)

	if minRttExpired || sampleRtt < b.minRtt || b.minRtt == 0 {
		return b.updateMinRttSlow(now, sampleRtt, minRttExpired)
	}

	return false
}

//go:noinline
func (b *bbrSender) updateMinRttSlow(now monotime.Time, sampleRtt time.Duration, minRttExpired bool) bool {
	if minRttExpired && b.ShouldExtendMinRttExpiry() {
		minRttExpired = false
	} else {
		b.minRtt = sampleRtt
	}
	b.minRttTimestamp = now
	// Reset since_last_probe_rtt fields.
	b.minRttSinceLastProbeRtt = InfiniteRTT
	b.appLimitedSinceLastProbeRtt = false
	return minRttExpired
}

func (b *bbrSender) ShouldExtendMinRttExpiry() bool {
	if b.probeRttDisabledIfAppLimited && b.appLimitedSinceLastProbeRtt {
		return true
	}

	minRttIncreasedSinceLastProbe := b.minRttSinceLastProbeRtt > time.Duration(float64(b.minRtt)*SimilarMinRttThreshold)
	if b.probeRttSkippedIfSimilarRtt && b.appLimitedSinceLastProbeRtt && !minRttIncreasedSinceLastProbe {
		return true
	}

	return false
}

func (b *bbrSender) UpdateRecoveryState(lastAckedPacket protocol.PacketNumber, hasLosses, isRoundStart bool) {
	if hasLosses {
		b.endRecoveryAt = b.lastSendPacket
	}
	switch b.recoveryState {
	case NOT_IN_RECOVERY:
		if hasLosses {
			b.recoveryState = CONSERVATION
			b.recoveryWindow = 0
			b.currentRoundTripEnd = b.lastSendPacket
			b.isAppLimitedRecovery = b.appLimitedRecovery && b.lastSampleIsAppLimited
		}
	case CONSERVATION:
		if isRoundStart {
			b.recoveryState = GROWTH
		}
		fallthrough
	case GROWTH:
		if !hasLosses && lastAckedPacket > b.endRecoveryAt {
			b.recoveryState = NOT_IN_RECOVERY
			b.isAppLimitedRecovery = false
		}
	}

	// isAppLimitedRecovery is only set while in recovery.
	if b.isAppLimitedRecovery {
		b.sampler.OnAppLimited()
	}
}

func (b *bbrSender) UpdateAckAggregationBytes(ackTime monotime.Time, ackedBytes protocol.ByteCount) protocol.ByteCount {
	// Compute how many bytes are expected to be delivered, assuming max bandwidth is correct.
	expectedAckedBytes := bytesInDuration(b.BandwidthEstimate(), ackTime.Sub(b.aggregationEpochStartTime))

	// Reset the current aggregation epoch as soon as the ack arrival rate is less
	// than or equal to the max bandwidth.
	if b.aggregationEpochBytes <= expectedAckedBytes {
		b.aggregationEpochBytes = ackedBytes
		b.aggregationEpochStartTime = ackTime
		return 0
	}

	return b.recordAckAggregation(expectedAckedBytes, ackedBytes)
}

//go:noinline
func (b *bbrSender) recordAckAggregation(expectedAckedBytes, ackedBytes protocol.ByteCount) protocol.ByteCount {
	// Compute how many extra bytes were delivered vs max bandwidth.
	b.aggregationEpochBytes += ackedBytes
	excess := b.aggregationEpochBytes - expectedAckedBytes
	b.maxAckHeight.updateMax(int64(excess), b.roundTripCount)
	return excess
}

// bytesInDuration returns the number of bytes delivered at rate bw within d.
// A plain int64 multiplication would overflow after an idle period of about a
// minute at 1 Gbps. Results above ~18 GB saturate at MaxByteCount.
func bytesInDuration(bw bandwidth, d time.Duration) protocol.ByteCount {
	if d <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bw/bytesPerSecond), uint64(d))
	if hi != 0 {
		return protocol.MaxByteCount
	}
	return protocol.ByteCount(lo / uint64(time.Second))
}

func (b *bbrSender) UpdateGainCyclePhase(now monotime.Time, priorInFlight protocol.ByteCount, hasLosses bool) {
	bytesInFlight := b.bytesInFlight
	shouldAdvanceGainCycling := now.Sub(b.lastCycleStart) > b.GetMinRtt()

	if b.pacingGain > 1.0 && !hasLosses && priorInFlight < b.GetTargetCongestionWindow(b.pacingGain) {
		shouldAdvanceGainCycling = false
	}

	if b.pacingGain < 1.0 && bytesInFlight <= b.GetTargetCongestionWindow(1.0) {
		shouldAdvanceGainCycling = true
	}

	if shouldAdvanceGainCycling {
		b.cycleCurrentOffset = (b.cycleCurrentOffset + 1) & (GainCycleLength - 1)
		b.lastCycleStart = now
		if b.drainToTarget && b.pacingGain < 1.0 && PacingGain[b.cycleCurrentOffset] == 1.0 &&
			bytesInFlight > b.GetTargetCongestionWindow(1.0) {
			return
		}
		b.pacingGain = PacingGain[b.cycleCurrentOffset]
	}
}

// bdp returns the current bandwidth-delay product in bytes, using a self-validating
// cache keyed on (minRtt, maxBandwidth) so direct field mutations in tests stay coherent.
func (b *bbrSender) bdp() protocol.ByteCount {
	if b.minRtt == b.cachedBdpMinRtt && bandwidth(b.maxBandwidth.estimates[0].sample) == b.cachedBdpBw {
		return b.cachedBdp
	}
	return b.computeBdp()
}

//go:noinline
func (b *bbrSender) computeBdp() protocol.ByteCount {
	minRtt := b.GetMinRtt()
	bw := bandwidth(b.maxBandwidth.estimates[0].sample)
	if minRtt == b.cachedBdpMinRtt && bw == b.cachedBdpBw {
		return b.cachedBdp
	}
	bdp := protocol.ByteCount(minRtt) * protocol.ByteCount(bw/bytesPerSecond) / protocol.ByteCount(time.Second)
	b.cachedBdpMinRtt = minRtt
	b.cachedBdpBw = bw
	b.cachedBdp = bdp
	return bdp
}

func (b *bbrSender) GetTargetCongestionWindow(gain float64) protocol.ByteCount {
	bdp := b.bdp()
	congestionWindow := protocol.ByteCount(gain * float64(bdp))

	if congestionWindow == 0 {
		congestionWindow = protocol.ByteCount(gain * float64(b.initialCongestionWindow))
	}

	return max(congestionWindow, b.minCongestionWindow)
}

func (b *bbrSender) CheckIfFullBandwidthReached() {
	if b.lastSampleIsAppLimited {
		return
	}

	target := bandwidth(float64(b.bandwidthAtLastRound) * StartupGrowthTarget)
	if b.BandwidthEstimate() >= target {
		b.bandwidthAtLastRound = b.BandwidthEstimate()
		b.roundsWithoutBandwidthGain = 0
		if b.expireAckAggregationInStartup {
			b.maxAckHeight.Reset(0, b.roundTripCount)
		}
		return
	}
	b.roundsWithoutBandwidthGain++
	if b.roundsWithoutBandwidthGain >= b.numStartupRtts || (b.exitStartupOnLoss && b.InRecovery()) {
		b.isAtFullBandwidth = true
	}
}

func (b *bbrSender) MaybeExitStartupOrDrain(now monotime.Time) {
	if b.mode == STARTUP && b.isAtFullBandwidth {
		b.OnExitStartup(now)
		b.setMode(DRAIN)
		b.pacingGain = b.drainGain
		b.congestionWindowGain = b.highCwndGain
	}
	if b.mode == DRAIN && b.bytesInFlight <= b.GetTargetCongestionWindow(1) {
		b.EnterProbeBandwidthMode(now)
	}
}

func (b *bbrSender) EnterProbeBandwidthMode(now monotime.Time) {
	b.setMode(PROBE_BW)
	b.congestionWindowGain = b.congestionWindowGainConst

	b.cycleCurrentOffset = rand.Int() % (GainCycleLength - 1)
	if b.cycleCurrentOffset >= 1 {
		b.cycleCurrentOffset += 1
	}

	b.lastCycleStart = now
	b.pacingGain = PacingGain[b.cycleCurrentOffset]
}

func (b *bbrSender) MaybeEnterOrExitProbeRtt(now monotime.Time, isRoundStart, minRttExpired bool) {
	if minRttExpired && !b.exitingQuiescence && b.mode != PROBE_RTT {
		if b.InSlowStart() {
			b.OnExitStartup(now)
		}
		b.setMode(PROBE_RTT)
		b.pacingGain = 1.0
		b.exitProbeRttAt = monotime.Time(0)
	}

	if b.mode == PROBE_RTT {
		b.sampler.OnAppLimited()
		if b.exitProbeRttAt.IsZero() {
			if b.bytesInFlight < b.ProbeRttCongestionWindow()+b.maxDatagramSize {
				b.exitProbeRttAt = now.Add(ProbeRttTime)
				b.probeRttRoundPassed = false
			}
		} else {
			if isRoundStart {
				b.probeRttRoundPassed = true
			}
			if !now.Before(b.exitProbeRttAt) && b.probeRttRoundPassed {
				b.minRttTimestamp = now
				if !b.isAtFullBandwidth {
					b.EnterStartupMode(now)
				} else {
					b.EnterProbeBandwidthMode(now)
				}
			}
		}
	}
	b.exitingQuiescence = false
}

func (b *bbrSender) ProbeRttCongestionWindow() protocol.ByteCount {
	if b.probeRttBasedOnBdp {
		return b.GetTargetCongestionWindow(ModerateProbeRttMultiplier)
	}
	return b.minCongestionWindow
}

// setMode switches the mode and logs the transition.
// Mode changes are rare, so this keeps qlog off the per-packet path.
func (b *bbrSender) setMode(mode bbrMode) {
	if b.qlogger != nil && mode != b.mode {
		b.qlogger.RecordEvent(qlog.CongestionStateUpdated{State: mode.qlogState()})
	}
	b.mode = mode
}

func (b *bbrSender) EnterStartupMode(now monotime.Time) {
	b.setMode(STARTUP)
	b.pacingGain = b.highGain
	b.congestionWindowGain = b.highCwndGain
}

func (b *bbrSender) OnExitStartup(now monotime.Time) {
	// Could add statistics tracking here
}

func (b *bbrSender) CalculatePacingRate() {
	bwEstimate := b.BandwidthEstimate()
	if bwEstimate == 0 {
		return
	}

	if b.isAtFullBandwidth {
		if b.pacingGain == 1.0 && bwEstimate <= 1<<53 {
			b.pacingRate = bwEstimate
		} else {
			b.pacingRate = bandwidth(b.pacingGain * float64(bwEstimate))
		}
		return
	}
	b.calculateStartupPacingRate(bwEstimate)
}

//go:noinline
func (b *bbrSender) calculateStartupPacingRate(bwEstimate bandwidth) {
	targetRate := bandwidth(b.pacingGain * float64(bwEstimate))

	// Once RTT measurements are available, initialize the stored pacing rate
	// without applying the high gain. PacingRate applies that gain as a fallback
	// until then.
	if b.pacingRate == 0 {
		b.pacingRate = bandwidthFromDelta(b.initialCongestionWindow, b.GetMinRtt())
		return
	}

	hasEverDetectedLoss := b.endRecoveryAt != protocol.InvalidPacketNumber
	if b.slowerStartup && hasEverDetectedLoss && b.hasNonAppLimitedSample {
		b.pacingRate = bandwidth(StartupAfterLossGain * float64(bwEstimate))
		return
	}

	if b.startupRateReductionMultiplier != 0 && hasEverDetectedLoss && b.hasNonAppLimitedSample {
		b.pacingRate = bandwidth((1.0 - (float64(b.startupBytesLost) * float64(b.startupRateReductionMultiplier) / float64(b.congestionWindow))) * float64(targetRate))
		b.pacingRate = max(b.pacingRate, bandwidth(StartupGrowthTarget*float64(bwEstimate)))
		return
	}

	b.pacingRate = max(b.pacingRate, targetRate)
}

func (b *bbrSender) CalculateCongestionWindow(ackedBytes, excessAcked protocol.ByteCount) {
	if b.mode == PROBE_RTT {
		return
	}

	targetWindow := b.GetTargetCongestionWindow(b.congestionWindowGain)
	if b.isAtFullBandwidth {
		targetWindow += protocol.ByteCount(b.maxAckHeight.GetBest())
	} else if b.enableAckAggregationDuringStartup {
		targetWindow += excessAcked
	}

	cwnd := b.congestionWindow
	addBytesAcked := !b.noBytesAckedInStartupRecovery || !b.InRecovery()
	if b.isAtFullBandwidth {
		cwnd = min(targetWindow, cwnd+ackedBytes)
	} else if addBytesAcked && (cwnd < targetWindow || b.sampler.totalBytesAcked < b.initialCongestionWindow) {
		cwnd += ackedBytes
	}

	cwnd = max(cwnd, b.minCongestionWindow)
	cwnd = min(cwnd, b.maxCongestionWindow)
	b.congestionWindow = cwnd
}

func (b *bbrSender) CalculateRecoveryWindow(ackedBytes, lostBytes protocol.ByteCount) {
	if b.rateBasedStartup && b.mode == STARTUP {
		return
	}

	if b.recoveryState == NOT_IN_RECOVERY {
		return
	}
	b.updateRecoveryWindow(ackedBytes, lostBytes)
}

// updateRecoveryWindow is split out of CalculateRecoveryWindow to keep it
// inlineable, since CalculateRecoveryWindow runs for every acked packet.
//
//go:noinline
func (b *bbrSender) updateRecoveryWindow(ackedBytes, lostBytes protocol.ByteCount) {
	if b.recoveryWindow == 0 {
		b.recoveryWindow = max(b.bytesInFlight+ackedBytes, b.minCongestionWindow)
		return
	}

	if b.recoveryWindow >= lostBytes {
		b.recoveryWindow -= lostBytes
	} else {
		b.recoveryWindow = b.maxDatagramSize
	}

	if b.recoveryState == GROWTH {
		b.recoveryWindow += ackedBytes
	}

	b.recoveryWindow = max(b.recoveryWindow, b.bytesInFlight+ackedBytes)
	if b.oneMSSConservation {
		b.recoveryWindow = max(b.recoveryWindow, b.bytesInFlight+b.maxDatagramSize)
	}
	b.recoveryWindow = max(b.recoveryWindow, b.minCongestionWindow)
}

func (b *bbrSender) GetMinRtt() time.Duration {
	if b.minRtt > 0 {
		return b.minRtt
	}
	if rtt := b.rttStats.SmoothedRTT(); rtt > 0 {
		return rtt
	}
	return InitialRtt
}

func minRtt(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// WindowedFilter is a windowed min/max filter, used for BBR's max bandwidth and
// max ack height estimates.
type WindowedFilter struct {
	// Time length of window.
	windowLength int64
	estimates    [3]Sample
	// isMinFilter selects MinFilter, otherwise MaxFilter is used
	isMinFilter bool
}

type Sample struct {
	sample int64
	time   int64
}

// MaxFilter compares two values and returns true if the first is greater than or equal
// to the second.
func MaxFilter(a, b int64) bool {
	return a >= b
}

// MinFilter compares two values and returns true if the first is less than or equal
// to the second.
func MinFilter(a, b int64) bool {
	return a <= b
}

func NewWindowedFilter(windowLength int64, isMinFilter bool) WindowedFilter {
	return WindowedFilter{
		windowLength: windowLength,
		isMinFilter:  isMinFilter,
	}
}

func (f *WindowedFilter) comparator(a, b int64) bool {
	if f.isMinFilter {
		return MinFilter(a, b)
	}
	return MaxFilter(a, b)
}

// SetWindowLength changes the window length.  Does not update any current samples.
func (f *WindowedFilter) SetWindowLength(windowLength int64) {
	f.windowLength = windowLength
}

func (f *WindowedFilter) GetBest() int64 {
	return f.estimates[0].sample
}

func (f *WindowedFilter) GetSecondBest() int64 {
	return f.estimates[1].sample
}

func (f *WindowedFilter) GetThirdBest() int64 {
	return f.estimates[2].sample
}

// updateMax is the specialized MaxFilter update path used by BBR's maxBandwidth
// and maxAckHeight filters.
func (f *WindowedFilter) updateMax(sample, time int64) {
	if f.estimates[0].sample == sample && f.estimates[0].time == time && time != 0 {
		return
	}
	if f.estimates[0].time == 0 || sample >= f.estimates[0].sample || (time-f.estimates[2].time) > f.windowLength {
		s := Sample{sample: sample, time: time}
		f.estimates[0] = s
		f.estimates[1] = s
		f.estimates[2] = s
		return
	}
	f.updateMaxSlow(sample, time)
}

//go:noinline
func (f *WindowedFilter) updateMaxSlow(sample, time int64) {
	if sample >= f.estimates[1].sample {
		s := Sample{sample: sample, time: time}
		f.estimates[1] = s
		f.estimates[2] = s
	} else if sample >= f.estimates[2].sample {
		f.estimates[2] = Sample{sample: sample, time: time}
	}

	// Expire and update estimates as necessary.
	if time-f.estimates[0].time > f.windowLength {
		f.estimates[0] = f.estimates[1]
		f.estimates[1] = f.estimates[2]
		f.estimates[2] = Sample{sample: sample, time: time}
		if time-f.estimates[0].time > f.windowLength {
			f.estimates[0] = f.estimates[1]
			f.estimates[1] = f.estimates[2]
		}
		return
	}
	if f.estimates[1].sample == f.estimates[0].sample && time-f.estimates[1].time > f.windowLength>>2 {
		s := Sample{sample: sample, time: time}
		f.estimates[1] = s
		f.estimates[2] = s
		return
	}

	if f.estimates[2].sample == f.estimates[1].sample && time-f.estimates[2].time > f.windowLength>>1 {
		f.estimates[2] = Sample{sample: sample, time: time}
	}
}

func (f *WindowedFilter) Update(sample int64, time int64) {
	if f.estimates[0].time == 0 || f.comparator(sample, f.estimates[0].sample) || (time-f.estimates[2].time) > f.windowLength {
		f.Reset(sample, time)
		return
	}

	if f.comparator(sample, f.estimates[1].sample) {
		f.estimates[1].sample = sample
		f.estimates[1].time = time
		f.estimates[2].sample = sample
		f.estimates[2].time = time
	} else if f.comparator(sample, f.estimates[2].sample) {
		f.estimates[2].sample = sample
		f.estimates[2].time = time
	}

	// Expire and update estimates as necessary.
	if time-f.estimates[0].time > f.windowLength {
		// The best estimate hasn't been updated for an entire window, so promote
		// second and third best estimates.
		f.estimates[0].sample = f.estimates[1].sample
		f.estimates[0].time = f.estimates[1].time
		f.estimates[1].sample = f.estimates[2].sample
		f.estimates[1].time = f.estimates[2].time
		f.estimates[2].sample = sample
		f.estimates[2].time = time
		// Need to iterate one more time. Check if the new best estimate is
		// outside the window as well, since it may also have been recorded a
		// long time ago. Don't need to iterate once more since we cover that
		// case at the beginning of the method.
		if time-f.estimates[0].time > f.windowLength {
			f.estimates[0].sample = f.estimates[1].sample
			f.estimates[0].time = f.estimates[1].time
			f.estimates[1].sample = f.estimates[2].sample
			f.estimates[1].time = f.estimates[2].time
		}
		return
	}
	if f.estimates[1].sample == f.estimates[0].sample && time-f.estimates[1].time > f.windowLength>>2 {
		// A quarter of the window has passed without a better sample, so the
		// second-best estimate is taken from the second quarter of the window.
		f.estimates[1].sample = sample
		f.estimates[1].time = time
		f.estimates[2].sample = sample
		f.estimates[2].time = time
		return
	}

	if f.estimates[2].sample == f.estimates[1].sample && time-f.estimates[2].time > f.windowLength>>1 {
		// We've passed a half of the window without a better estimate, so take
		// a third-best estimate from the second half of the window.
		f.estimates[2].sample = sample
		f.estimates[2].time = time
	}
}

func (f *WindowedFilter) Reset(newSample int64, newTime int64) {
	f.estimates[0].sample = newSample
	f.estimates[0].time = newTime
	f.estimates[1].sample = newSample
	f.estimates[1].time = newTime
	f.estimates[2].sample = newSample
	f.estimates[2].time = newTime
}
