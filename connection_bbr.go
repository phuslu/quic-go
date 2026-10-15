package quic

import "github.com/quic-go/quic-go/internal/ackhandler"

// onApplicationLimited tells the congestion controller that the connection
// has no more data to send.
func (c *Conn) onApplicationLimited() {
	ackhandler.OnApplicationLimited(c.sentPacketHandler)
}
