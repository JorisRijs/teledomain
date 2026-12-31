// Package capture reads incoming packets from a network interface into the
// spool.
package capture

import (
	"net/netip"
	"time"
)

type Config struct {
	Interface   string
	Promiscuous bool
	RingMB      int
	// A segment is sealed once it reaches either limit.
	RotateEvery time.Duration
	RotateBytes int64
	// ExcludeNets lists source networks whose packets are counted, not stored.
	ExcludeNets []netip.Prefix
}
