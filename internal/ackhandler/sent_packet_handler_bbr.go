package ackhandler

import (
	"math"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// This file adds the BBR sender and its ACK-event handling around the upstream
// sentPacketHandler. To keep the changes to upstream code minimal, the upstream
// NewSentPacketHandler, ReceivedAck and OnLossDetectionTimeout are renamed and
// wrapped by the functions below.

// congestionEventer is implemented by congestion controllers that update their
// model once per ACK frame or loss detection timeout, instead of once per
// acknowledged or lost packet.
type congestionEventer interface {
	BeginAckEvent(eventTime monotime.Time)
	EndAckEvent(priorInFlight protocol.ByteCount, eventTime monotime.Time)
	// RemoveObsoletePackets stops tracking packets below leastUnacked,
	// which were neither acknowledged nor declared lost.
	RemoveObsoletePackets(leastUnacked protocol.PacketNumber)
}

// NewSentPacketHandler creates a new sentPacketHandler using the configured
// congestion controller.
func NewSentPacketHandler(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	cc congestion.Algorithm,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	bbrOptions ...congestion.BBROptions,
) SentPacketHandler {
	if cc != congestion.AlgorithmBBR {
		return newSentPacketHandler(
			initialPN,
			initialMaxDatagramSize,
			rttStats,
			connStats,
			clientAddressValidated,
			enableECN,
			cc,
			ignorePacketsBelow,
			pers,
			qlogger,
			logger,
		)
	}
	var opts congestion.BBROptions
	if len(bbrOptions) > 0 {
		opts = bbrOptions[0]
	}
	h := newSentPacketHandler(
		initialPN,
		initialMaxDatagramSize,
		rttStats,
		connStats,
		clientAddressValidated,
		// Like quiche's BBRv1 (BbrSender::EnableECT0 returns false), the BBR
		// sender doesn't react to CE marks, so it doesn't mark packets as
		// ECN-capable. Without an ECN tracker, MigratedPath doesn't enable ECN
		// either.
		false,
		congestion.AlgorithmBBR,
		ignorePacketsBelow,
		pers,
		withoutRenoState(qlogger),
		logger,
	).(*sentPacketHandler)
	h.qlogger = qlogger
	h.congestion = h.newBBRSender(initialMaxDatagramSize, opts)
	return h
}

func (h *sentPacketHandler) newBBRSender(initialMaxDatagramSize protocol.ByteCount, opts congestion.BBROptions) congestion.SendAlgorithm {
	return congestion.NewBBRSender(
		congestion.DefaultClock{},
		h.rttStats,
		h.connStats,
		initialMaxDatagramSize,
		true, // ignored by BBR, retained for the NewReno-compatible signature
		h.qlogger,
		opts,
	)
}

// renoStateFilter drops the slow start state that the Reno sender logs when
// it is created, since it is replaced by the BBR sender right away.
type renoStateFilter struct{ qlogwriter.Recorder }

func (r renoStateFilter) RecordEvent(ev qlogwriter.Event) {
	if e, ok := ev.(qlog.CongestionStateUpdated); ok && e.State == qlog.CongestionStateSlowStart {
		return
	}
	r.Recorder.RecordEvent(ev)
}

func withoutRenoState(qlogger qlogwriter.Recorder) qlogwriter.Recorder {
	if qlogger == nil {
		return nil
	}
	return renoStateFilter{qlogger}
}

// ReceivedAck wraps receivedAck in an ACK event, so that the congestion controller
// sees the losses and acknowledged packets of one ACK frame as a single event.
func (h *sentPacketHandler) ReceivedAck(ack *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) (bool /* contained 1-RTT packet */, error) {
	if bbr, ok := h.congestion.(*congestion.BBRSender); ok {
		bbr.BeginAckEvent(rcvTime)
		priorInFlight := h.bytesInFlight
		acked1RTTPacket, err := h.receivedAck(ack, encLevel, rcvTime)
		bbr.EndAckEvent(priorInFlight, rcvTime)
		bbr.RemoveObsoletePackets(h.leastUnacked())
		// bbr.EndAckEvent already updates connStats.CongestionWindow when it changes.
		// receivedAck logs the metrics before the model is updated.
		if h.qlogger != nil {
			h.qlogMetricsUpdated()
		}
		return acked1RTTPacket, err
	}
	ev, ok := h.congestion.(congestionEventer)
	if !ok {
		acked1RTTPacket, err := h.receivedAck(ack, encLevel, rcvTime)
		h.connStats.CongestionWindow.Store(uint64(h.congestion.GetCongestionWindow()))
		return acked1RTTPacket, err
	}
	ev.BeginAckEvent(rcvTime)
	priorInFlight := h.bytesInFlight
	acked1RTTPacket, err := h.receivedAck(ack, encLevel, rcvTime)
	ev.EndAckEvent(priorInFlight, rcvTime)
	ev.RemoveObsoletePackets(h.leastUnacked())
	h.connStats.CongestionWindow.Store(uint64(h.congestion.GetCongestionWindow()))
	// receivedAck logs the metrics before the model is updated.
	if h.qlogger != nil {
		h.qlogMetricsUpdated()
	}
	return acked1RTTPacket, err
}

// OnLossDetectionTimeout wraps onLossDetectionTimeout in an event, so that the
// congestion controller sees all packets declared lost by the timer as a
// single event.
func (h *sentPacketHandler) OnLossDetectionTimeout(now monotime.Time) error {
	if bbr, ok := h.congestion.(*congestion.BBRSender); ok {
		bbr.BeginAckEvent(now)
		priorInFlight := h.bytesInFlight
		err := h.onLossDetectionTimeout(now)
		bbr.EndAckEvent(priorInFlight, now)
		bbr.RemoveObsoletePackets(h.leastUnacked())
		// onLossDetectionTimeout logs the metrics before the model is updated.
		if h.qlogger != nil {
			h.qlogMetricsUpdated()
		}
		return err
	}
	ev, ok := h.congestion.(congestionEventer)
	if !ok {
		return h.onLossDetectionTimeout(now)
	}
	ev.BeginAckEvent(now)
	priorInFlight := h.bytesInFlight
	err := h.onLossDetectionTimeout(now)
	ev.EndAckEvent(priorInFlight, now)
	ev.RemoveObsoletePackets(h.leastUnacked())
	h.connStats.CongestionWindow.Store(uint64(h.congestion.GetCongestionWindow()))
	// onLossDetectionTimeout logs the metrics before the model is updated.
	if h.qlogger != nil {
		h.qlogMetricsUpdated()
	}
	return err
}

// leastUnacked returns the first packet number that is still tracked. Packets
// below it that the congestion controller still tracks were dropped without
// being acknowledged or declared lost, e.g. when their packet number space was
// dropped, or a PTO probe declared them lost.
func (h *sentPacketHandler) leastUnacked() protocol.PacketNumber {
	if pn := h.hist.FirstPacketNumber(); pn != protocol.InvalidPacketNumber {
		return pn
	}
	return math.MaxInt64
}

// OnApplicationLimited is called when the connection has no more data to send.
func (h *sentPacketHandler) OnApplicationLimited() {
	if bbr, ok := h.congestion.(*congestion.BBRSender); ok {
		bbr.OnApplicationLimited()
		return
	}
	if appLimited, ok := h.congestion.(interface{ OnApplicationLimited() }); ok {
		appLimited.OnApplicationLimited()
	}
}

// OnApplicationLimited notifies the congestion controller in h that the
// connection has no more data to send, using a concrete type assertion on the
// hot path to avoid an interface-to-interface lookup.
func OnApplicationLimited(h SentPacketHandler) {
	if sph, ok := h.(*sentPacketHandler); ok {
		sph.OnApplicationLimited()
		return
	}
	if appLimited, ok := h.(interface{ OnApplicationLimited() }); ok {
		appLimited.OnApplicationLimited()
	}
}
