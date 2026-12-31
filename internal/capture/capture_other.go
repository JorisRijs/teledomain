//go:build !linux

package capture

import (
	"context"
	"errors"

	"github.com/JorisRijs/teledomain/internal/spool"
)

// Run is only implemented on Linux, which AF_PACKET is specific to.
func Run(context.Context, Config, *spool.Dir, chan<- struct{}) error {
	return errors.New("live capture uses AF_PACKET sockets and only works on Linux; use 'import' for pcap files")
}
