package congestion

import (
	"math"
	"math/bits"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

const infiniteBandwidth = bandwidth(math.MaxUint64)

// SendTimeState is a subset of ConnectionStateOnSentPacket which is returned
// to the caller when the packet is acked or lost.
type SendTimeState struct {
	// Whether other states in this object is valid.
	isValid bool
	// Whether the sender is app limited at the time the packet was sent.
	// App limited bandwidth sample might be artificially low because the sender
	// did not have enough data to send in order to saturate the link.
	isAppLimited bool
	// Total number of sent bytes at the time the packet was sent.
	// Includes the packet itself.
	totalBytesSent protocol.ByteCount
	// Total number of acked bytes at the time the packet was sent.
	totalBytesAcked protocol.ByteCount
	// Size of the packet.
	size protocol.ByteCount
}

// ConnectionStateOnSentPacket represents the information about a sent packet
// and the state of the connection at the moment the packet was sent,
// specifically the information about the most recently acknowledged packet at
// that moment.
//
// One of these is written for every packet sent and read back for every packet
// acked or lost, so the struct is kept to exactly 64 bytes (one cache line,
// power-of-two stride, no pointers): the SendTimeState fields are inlined, and
// the ring buffer's present flag lives in the padding.
type ConnectionStateOnSentPacket struct {
	// Time at which the packet is sent.
	sendTime monotime.Time
	// The value of |lastAckedPacketSentTime| at the time the packet was
	// sent.
	lastAckedPacketSentTime monotime.Time
	// The value of |lastAckedPacketAckTime| at the time the packet was
	// sent.
	lastAckedPacketAckTime monotime.Time
	// The value of |totalBytesSentAtLastAckedPacket| at the time the
	// packet was sent.
	totalBytesSentAtLastAckedPacket protocol.ByteCount
	// Send time states that are returned to the congestion controller when the
	// packet is acked or lost, see SendTimeState.
	totalBytesSent  protocol.ByteCount
	totalBytesAcked protocol.ByteCount
	// Size of the packet.
	size protocol.ByteCount
	// Whether the sender was app limited at the time the packet was sent.
	isAppLimited bool
	// Whether this slot of the ConnectionStates ring buffer holds a packet.
	present bool
}

// Compile-time check that ConnectionStateOnSentPacket is exactly 64 bytes
// (one cache line and a power-of-two stride for single-shift indexing).
var _ [64 - unsafe.Sizeof(ConnectionStateOnSentPacket{})]byte
var _ [unsafe.Sizeof(ConnectionStateOnSentPacket{}) - 64]byte

// BandwidthSample
type BandwidthSample struct {
	// The bandwidth at that particular sample. Zero if no valid bandwidth sample
	// is available.
	bandwidth bandwidth
	// The RTT measurement at this particular sample.  Zero if no RTT sample is
	// available.  Does not correct for delayed ack time.
	rtt time.Duration
	// States captured when the packet was sent.
	stateAtSend SendTimeState
}

func NewBandwidthSample() BandwidthSample {
	return BandwidthSample{
		// FIXME: the default value of original code is zero.
		rtt: InfiniteRTT,
	}
}

// BandwidthSampler keeps track of sent and acknowledged packets and outputs a
// bandwidth sample for every packet acknowledged. The samples are taken for
// individual packets, and are not filtered; the consumer has to filter the
// bandwidth samples itself. In certain cases, the sampler will locally severely
// underestimate the bandwidth, hence a maximum filter with a size of at least
// one RTT is recommended.
type BandwidthSampler struct {
	// Hot per-packet fields packed into a single 64-byte cache line.
	// The total number of congestion controlled bytes sent during the connection.
	totalBytesSent protocol.ByteCount
	// The total number of congestion controlled bytes which were acknowledged.
	totalBytesAcked protocol.ByteCount
	// The value of |totalBytesSent| at the time the last acknowledged packet
	// was sent. Valid only when |lastAckedPacketSentTime| is valid.
	totalBytesSentAtLastAckedPacket protocol.ByteCount
	// The time at which the last acknowledged packet was sent. Set to
	// zero value if no valid timestamp is available.
	lastAckedPacketSentTime monotime.Time
	// The time at which the most recent packet was acknowledged.
	lastAckedPacketAckTime monotime.Time
	// The most recently sent packet.
	lastSendPacket protocol.PacketNumber
	// The packet that will be acknowledged after this one will cause the sampler
	// to exit the app-limited phase.
	endOfAppLimitedPhase protocol.PacketNumber
	// Indicates whether the bandwidth sampler is currently in an app-limited
	// phase.
	isAppLimited bool
	// Record of the connection state at the point where each packet in flight was
	// sent, indexed by the packet number.
	connectionStats ConnectionStates
	// The total number of congestion controlled bytes which were lost (cold).
	totalBytesLost protocol.ByteCount
}

func NewBandwidthSampler() *BandwidthSampler {
	return &BandwidthSampler{}
}

// OnPacketSent Inputs the sent packet information into the sampler. Assumes that all
// packets are sent in order. The information about the packet will not be
// released from the sampler until it the packet is either acknowledged or
// declared lost.
func (s *BandwidthSampler) OnPacketSent(sentTime monotime.Time, lastSentPacket protocol.PacketNumber, sentBytes, bytesInFlight protocol.ByteCount, hasRetransmittableData bool) {
	s.lastSendPacket = lastSentPacket

	if !hasRetransmittableData {
		return
	}
	s.onRetransmittablePacketSent(sentTime, lastSentPacket, sentBytes, bytesInFlight)
}

func (s *BandwidthSampler) onRetransmittablePacketSent(sentTime monotime.Time, lastSentPacket protocol.PacketNumber, sentBytes, bytesInFlight protocol.ByteCount) {
	s.lastSendPacket = lastSentPacket
	s.totalBytesSent += sentBytes

	// If there are no packets in flight, the time at which the new transmission
	// opens can be treated as the A_0 point for the purpose of bandwidth
	// sampling.
	if bytesInFlight == 0 {
		s.lastAckedPacketAckTime = sentTime
		s.totalBytesSentAtLastAckedPacket = s.totalBytesSent
		s.lastAckedPacketSentTime = sentTime
	}

	cs := &s.connectionStats
	if entries := cs.entries; uint(cs.length) < uint(len(entries)) {
		length := cs.length
		if length > 0 && lastSentPacket == cs.firstPacket+protocol.PacketNumber(length) {
			e := &entries[uint(cs.head+length)&uint(len(entries)-1)]
			e.sendTime = sentTime
			e.lastAckedPacketSentTime = s.lastAckedPacketSentTime
			e.lastAckedPacketAckTime = s.lastAckedPacketAckTime
			e.totalBytesSentAtLastAckedPacket = s.totalBytesSentAtLastAckedPacket
			e.totalBytesSent = s.totalBytesSent
			e.totalBytesAcked = s.totalBytesAcked
			e.size = sentBytes
			e.isAppLimited = s.isAppLimited
			e.present = true
			cs.length = length + 1
			cs.numPresent++
			return
		}
		if length == 0 && lastSentPacket != protocol.InvalidPacketNumber {
			cs.firstPacket = lastSentPacket
			e := &entries[0]
			e.sendTime = sentTime
			e.lastAckedPacketSentTime = s.lastAckedPacketSentTime
			e.lastAckedPacketAckTime = s.lastAckedPacketAckTime
			e.totalBytesSentAtLastAckedPacket = s.totalBytesSentAtLastAckedPacket
			e.totalBytesSent = s.totalBytesSent
			e.totalBytesAcked = s.totalBytesAcked
			e.size = sentBytes
			e.isAppLimited = s.isAppLimited
			e.present = true
			cs.length = 1
			cs.numPresent = 1
			return
		}
	}
	cs.insertSlow(lastSentPacket, sentTime, sentBytes, s)
}

// OnPacketAcked Notifies the sampler that the |lastAckedPacket| is acknowledged.
// It returns false if the sampler doesn't know about the packet (because it was
// never sent, or was already acked, lost or discarded).
// Otherwise, it writes the bandwidth sample to |sample|. If no bandwidth sample
// is available, sample.stateAtSend.isValid is false.
func (s *BandwidthSampler) OnPacketAcked(ackTime monotime.Time, lastAckedPacket protocol.PacketNumber, sample *BandwidthSample) bool {
	offset := lastAckedPacket - s.connectionStats.firstPacket
	sentPacket := s.connectionStats.entryAt(offset)
	if sentPacket == nil {
		return false
	}
	s.onPacketAckedInner(ackTime, lastAckedPacket, sentPacket, sample)
	s.connectionStats.removeAt(offset, sentPacket)
	return true
}

// onPacketAckedInner Handles the actual bandwidth calculations, whereas the outer method handles
// retrieving and removing |sentPacket|.
func (s *BandwidthSampler) onPacketAckedInner(ackTime monotime.Time, lastAckedPacket protocol.PacketNumber, sentPacket *ConnectionStateOnSentPacket, sample *BandwidthSample) {
	s.totalBytesAcked += sentPacket.size

	s.totalBytesSentAtLastAckedPacket = sentPacket.totalBytesSent
	s.lastAckedPacketSentTime = sentPacket.sendTime
	s.lastAckedPacketAckTime = ackTime

	// Exit app-limited phase once a packet that was sent while the connection is
	// not app-limited is acknowledged.
	if s.isAppLimited && lastAckedPacket > s.endOfAppLimitedPhase {
		s.isAppLimited = false
	}

	// There might have been no packets acknowledged at the moment when the
	// current packet was sent. In that case, there is no bandwidth sample to
	// make.
	if sentPacket.lastAckedPacketSentTime.IsZero() {
		*sample = NewBandwidthSample()
		return
	}

	// During the slope calculation, ensure that ack time of the current packet is
	// always larger than the time of the previous packet, otherwise division by
	// zero or integer underflow can occur.
	if !ackTime.After(sentPacket.lastAckedPacketAckTime) {
		*sample = NewBandwidthSample()
		return
	}

	ackBytes := s.totalBytesAcked - sentPacket.totalBytesAcked
	ackDelta := ackTime.Sub(sentPacket.lastAckedPacketAckTime)
	numBytes := ackBytes
	numDelta := ackDelta
	if sentPacket.sendTime.After(sentPacket.lastAckedPacketSentTime) {
		sendBytes := sentPacket.totalBytesSent - sentPacket.totalBytesSentAtLastAckedPacket
		sendDelta := sentPacket.sendTime.Sub(sentPacket.lastAckedPacketSentTime)
		sHi, sLo := bits.Mul64(uint64(sendBytes), uint64(ackDelta))
		aHi, aLo := bits.Mul64(uint64(ackBytes), uint64(sendDelta))
		if sHi < aHi || (sHi == aHi && sLo <= aLo) {
			numBytes = sendBytes
			numDelta = sendDelta
		}
	}

	// Note: this sample does not account for delayed acknowledgement time.  This
	// means that the RTT measurements here can be artificially high, especially
	// on low bandwidth connections.
	sample.bandwidth = bandwidthFromDelta(numBytes, numDelta)
	sample.rtt = ackTime.Sub(sentPacket.sendTime)
	SentPacketToSendTimeState(sentPacket, &sample.stateAtSend)
}

// OnPacketLost Informs the sampler that a packet is considered lost and it should no
// longer keep track of it.
func (s *BandwidthSampler) OnPacketLost(packetNumber protocol.PacketNumber) SendTimeState {
	var sendTimeState SendTimeState
	offset := packetNumber - s.connectionStats.firstPacket
	if sentPacket := s.connectionStats.entryAt(offset); sentPacket != nil {
		s.totalBytesLost += sentPacket.size
		SentPacketToSendTimeState(sentPacket, &sendTimeState)
		s.connectionStats.removeAt(offset, sentPacket)
	}
	return sendTimeState
}

// RemoveObsoletePackets stops tracking all packets below leastUnacked.
func (s *BandwidthSampler) RemoveObsoletePackets(leastUnacked protocol.PacketNumber) {
	// This runs for every ACK, and there's usually nothing to remove.
	if s.connectionStats.length > 0 && s.connectionStats.firstPacket < leastUnacked {
		s.connectionStats.RemoveBefore(leastUnacked)
	}
}

// OnAppLimited Informs the sampler that the connection is currently app-limited, causing
// the sampler to enter the app-limited phase.  The phase will expire by
// itself.
func (s *BandwidthSampler) OnAppLimited() {
	s.isAppLimited = true
	s.endOfAppLimitedPhase = s.lastSendPacket
}

// SentPacketToSendTimeState Copy a subset of the (private) ConnectionStateOnSentPacket to the (public)
// SendTimeState. Always set send_time_state->is_valid to true.
func SentPacketToSendTimeState(sentPacket *ConnectionStateOnSentPacket, sendTimeState *SendTimeState) {
	sendTimeState.isAppLimited = sentPacket.isAppLimited
	sendTimeState.totalBytesSent = sentPacket.totalBytesSent
	sendTimeState.totalBytesAcked = sentPacket.totalBytesAcked
	sendTimeState.size = sentPacket.size
	sendTimeState.isValid = true
}

// minConnectionStatesSize is the initial size of the ConnectionStates ring buffer.
// It must be a power of two.
const minConnectionStatesSize = 64

// ConnectionStates Record of the connection state at the point where each packet in flight was
// sent, indexed by the packet number.
// It is a ring buffer of values, modeled after quiche's PacketNumberIndexedQueue:
// packets are inserted in increasing packet number order and are usually removed
// close to the front, so no per-packet allocations are needed once warmed up.
type ConnectionStates struct {
	// The ring buffer. Its length is always a power of two (or zero), so that
	// indices can be wrapped with a mask instead of a modulo.
	entries []ConnectionStateOnSentPacket
	// index of the entry for firstPacket in entries
	head int
	// number of entries in use, including removed ones that are not at the front
	length int
	// number of entries that are present
	numPresent  int
	firstPacket protocol.PacketNumber
}

func (s *ConnectionStates) lastPacket() protocol.PacketNumber {
	return s.firstPacket + protocol.PacketNumber(s.length) - 1
}

// index wraps a logical position into the ring buffer.
func (s *ConnectionStates) index(i int) int {
	return i & (len(s.entries) - 1)
}

func (s *ConnectionStates) entryAt(offset protocol.PacketNumber) *ConnectionStateOnSentPacket {
	if offset < 0 || offset >= protocol.PacketNumber(s.length) {
		return nil
	}
	entries := s.entries
	e := &entries[uint(s.head+int(offset))&uint(len(entries)-1)]
	if !e.present {
		return nil
	}
	return e
}

func (s *ConnectionStates) entry(packetNumber protocol.PacketNumber) *ConnectionStateOnSentPacket {
	return s.entryAt(packetNumber - s.firstPacket)
}

// pushBack appends an entry and returns it.
// The caller is responsible for initializing the entry, including its present flag.
func (s *ConnectionStates) pushBack() *ConnectionStateOnSentPacket {
	if s.length == len(s.entries) {
		s.grow()
	}
	entries := s.entries
	e := &entries[uint(s.head+s.length)&uint(len(entries)-1)]
	s.length++
	return e
}

// grow doubles the capacity of the ring buffer, moving the first entry to the front.
//
//go:noinline
func (s *ConnectionStates) grow() {
	newEntries := make([]ConnectionStateOnSentPacket, max(2*len(s.entries), minConnectionStatesSize))
	n := copy(newEntries, s.entries[s.head:])
	copy(newEntries[n:], s.entries[:s.head])
	s.entries = newEntries
	s.head = 0
}

func (s *ConnectionStates) Insert(packetNumber protocol.PacketNumber, sentTime monotime.Time, bytes protocol.ByteCount, sampler *BandwidthSampler) bool {
	if entries := s.entries; uint(s.length) < uint(len(entries)) {
		length := s.length
		if length > 0 && packetNumber == s.firstPacket+protocol.PacketNumber(length) {
			e := &entries[uint(s.head+length)&uint(len(entries)-1)]
			e.sendTime = sentTime
			e.lastAckedPacketSentTime = sampler.lastAckedPacketSentTime
			e.lastAckedPacketAckTime = sampler.lastAckedPacketAckTime
			e.totalBytesSentAtLastAckedPacket = sampler.totalBytesSentAtLastAckedPacket
			e.totalBytesSent = sampler.totalBytesSent
			e.totalBytesAcked = sampler.totalBytesAcked
			e.size = bytes
			e.isAppLimited = sampler.isAppLimited
			e.present = true
			s.length = length + 1
			s.numPresent++
			return true
		}
		if length == 0 && packetNumber != protocol.InvalidPacketNumber {
			s.firstPacket = packetNumber
			e := &entries[0]
			e.sendTime = sentTime
			e.lastAckedPacketSentTime = sampler.lastAckedPacketSentTime
			e.lastAckedPacketAckTime = sampler.lastAckedPacketAckTime
			e.totalBytesSentAtLastAckedPacket = sampler.totalBytesSentAtLastAckedPacket
			e.totalBytesSent = sampler.totalBytesSent
			e.totalBytesAcked = sampler.totalBytesAcked
			e.size = bytes
			e.isAppLimited = sampler.isAppLimited
			e.present = true
			s.length = 1
			s.numPresent = 1
			return true
		}
	}
	return s.insertSlow(packetNumber, sentTime, bytes, sampler)
}

//go:noinline
func (s *ConnectionStates) insertSlow(packetNumber protocol.PacketNumber, sentTime monotime.Time, bytes protocol.ByteCount, sampler *BandwidthSampler) bool {
	if packetNumber == protocol.InvalidPacketNumber {
		return false
	}
	if s.length == 0 {
		s.firstPacket = packetNumber
	} else if packetNumber <= s.lastPacket() {
		return false
	} else {
		// fill gaps with absent entries
		for s.lastPacket()+1 < packetNumber {
			s.pushBack().present = false
		}
	}
	e := s.pushBack()
	e.sendTime = sentTime
	e.lastAckedPacketSentTime = sampler.lastAckedPacketSentTime
	e.lastAckedPacketAckTime = sampler.lastAckedPacketAckTime
	e.totalBytesSentAtLastAckedPacket = sampler.totalBytesSentAtLastAckedPacket
	e.totalBytesSent = sampler.totalBytesSent
	e.totalBytesAcked = sampler.totalBytesAcked
	e.size = bytes
	e.isAppLimited = sampler.isAppLimited
	e.present = true
	s.numPresent++
	return true
}

// Get returns the state of the packet. The returned pointer is only valid until
// the next call to Insert or Remove.
func (s *ConnectionStates) Get(packetNumber protocol.PacketNumber) *ConnectionStateOnSentPacket {
	return s.entry(packetNumber)
}

// Remove removes the packet from the queue and returns a copy of its state.
func (s *ConnectionStates) Remove(packetNumber protocol.PacketNumber) (ConnectionStateOnSentPacket, bool) {
	offset := packetNumber - s.firstPacket
	e := s.entryAt(offset)
	if e == nil {
		return ConnectionStateOnSentPacket{}, false
	}
	state := *e
	s.removeAt(offset, e)
	return state, true
}

// RemoveBefore removes all packets below packetNumber.
//
//go:noinline
func (s *ConnectionStates) RemoveBefore(packetNumber protocol.PacketNumber) {
	for s.length > 0 && s.firstPacket < packetNumber {
		if s.entries[s.head].present {
			s.entries[s.head].present = false
			s.numPresent--
		}
		s.head = s.index(s.head + 1)
		s.length--
		s.firstPacket++
	}
	if s.numPresent == 0 {
		s.head = 0
		s.length = 0
		return
	}
	s.advanceFront()
}

// advanceFront skips absent entries at the front of the queue.
// Precondition: s.numPresent > 0.
//
//go:noinline
func (s *ConnectionStates) advanceFront() {
	entries := s.entries
	mask := uint(len(entries) - 1)
	head := uint(s.head)
	length := s.length
	first := s.firstPacket
	for !entries[head&mask].present {
		head = (head + 1) & mask
		length--
		first++
	}
	s.head = int(head)
	s.length = length
	s.firstPacket = first
}

// removeAt marks an entry obtained from entryAt(offset) as absent, and drops
// absent entries from the front of the queue when removing at offset 0.
func (s *ConnectionStates) removeAt(offset protocol.PacketNumber, e *ConnectionStateOnSentPacket) {
	e.present = false
	s.numPresent--
	if offset != 0 {
		// Because entries[head].present is invariant true whenever length > 0,
		// removing any slot at offset > 0 leaves entries[head].present == true.
		return
	}
	if s.numPresent == 0 {
		s.head = 0
		s.length = 0
		return
	}
	s.head = (s.head + 1) & (len(s.entries) - 1)
	s.length--
	s.firstPacket++
	if s.numPresent != s.length {
		s.advanceFront()
	}
}

func minBandwidth(a, b bandwidth) bandwidth {
	if a < b {
		return a
	}
	return b
}
