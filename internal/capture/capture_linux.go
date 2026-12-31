package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gopacket/gopacket/afpacket"
	"github.com/gopacket/gopacket/layers"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/JorisRijs/teledomain/internal/decode"
	"github.com/JorisRijs/teledomain/internal/spool"
)

const (
	blockSize   = 1 << 20
	pollTimeout = 200 * time.Millisecond
	flushEvery  = time.Second
)

// Run captures until ctx is cancelled, signalling sealed after each completed
// segment. It returns an error when capture cannot continue, including when
// the interface goes down: a telescope must not have silent gaps.
func Run(ctx context.Context, cfg Config, dir *spool.Dir, sealed chan<- struct{}) (err error) {
	link, err := linkType(cfg.Interface)
	if err != nil {
		return err
	}
	sock, err := afpacket.NewTPacket(
		afpacket.OptInterface(cfg.Interface),
		afpacket.OptTPacketVersion(afpacket.TPacketVersion3),
		afpacket.OptBlockSize(blockSize),
		afpacket.OptNumBlocks(cfg.RingMB),
		afpacket.OptPollTimeout(pollTimeout),
		// The NIC strips VLAN tags; put them back so stored bytes match the wire.
		afpacket.OptAddVLANHeader(true),
	)
	if err != nil {
		if errors.Is(err, unix.EPERM) {
			return fmt.Errorf("opening AF_PACKET socket on %s: %w (needs root or CAP_NET_RAW)", cfg.Interface, err)
		}
		return fmt.Errorf("opening AF_PACKET socket on %s: %w", cfg.Interface, err)
	}
	defer sock.Close()

	filter, err := bpf.Assemble(incomingOnly)
	if err != nil {
		return err
	}
	if err := sock.SetBPF(filter); err != nil {
		return fmt.Errorf("installing incoming-only filter: %w", err)
	}
	// Packets that arrived between socket creation and here were not filtered.
	filteredFrom := time.Now()
	if cfg.Promiscuous {
		if err := sock.SetPromiscuous(true); err != nil {
			return fmt.Errorf("enabling promiscuous mode: %w", err)
		}
	}

	seg, err := dir.Create(cfg.Interface, link)
	if err != nil {
		return err
	}
	var totalDrops uint64
	seal := func() error {
		if seg == nil { // a rotation failed halfway
			return nil
		}
		done := seg
		seg = nil
		var drops *uint64
		if _, stats, err := sock.SocketStats(); err != nil {
			slog.Warn("reading socket statistics", "err", err)
		} else {
			d := uint64(stats.Drops()) - totalDrops // Drops is cumulative
			totalDrops += d
			drops = &d
			if d > 0 {
				slog.Warn("kernel dropped packets; consider a larger -ring-mb", "drops", d)
			}
		}
		if err := done.Seal(drops); err != nil {
			return fmt.Errorf("sealing segment: %w", err)
		}
		slog.Info("segment sealed", "packets", done.Packets, "bytes", done.Bytes, "excluded", done.Meta.Excluded)
		select {
		case sealed <- struct{}{}:
		default: // loader already has a wake-up queued
		}
		return nil
	}
	defer func() { err = errors.Join(err, seal()) }()

	slog.Info("capturing", "interface", cfg.Interface, "link", link, "promiscuous", cfg.Promiscuous)
	rotateAt := time.Now().Add(cfg.RotateEvery)
	flushAt := time.Now().Add(flushEvery)
	for ctx.Err() == nil {
		data, ci, err := sock.ZeroCopyReadPacketData()
		switch {
		case errors.Is(err, afpacket.ErrTimeout):
		case err != nil:
			return fmt.Errorf("reading from %s (is the interface up?): %w", cfg.Interface, err)
		case ci.Timestamp.Before(filteredFrom):
		case excluded(cfg.ExcludeNets, link, data):
			seg.Meta.Excluded++
		default:
			if err := seg.Write(ci, data); err != nil {
				return fmt.Errorf("writing to spool: %w", err)
			}
		}

		now := time.Now()
		if now.After(rotateAt) || seg.Bytes >= cfg.RotateBytes {
			if err := seal(); err != nil {
				return err
			}
			if seg, err = dir.Create(cfg.Interface, link); err != nil {
				return err
			}
			rotateAt = now.Add(cfg.RotateEvery)
		}
		if now.After(flushAt) {
			if err := seg.Flush(); err != nil {
				return fmt.Errorf("writing to spool: %w", err)
			}
			flushAt = now.Add(flushEvery)
		}
	}
	return nil
}

// incomingOnly drops, in the kernel, everything this host sends itself.
var incomingOnly = []bpf.Instruction{
	bpf.LoadExtension{Num: bpf.ExtType},
	bpf.JumpIf{Cond: bpf.JumpEqual, Val: unix.PACKET_OUTGOING, SkipTrue: 1},
	bpf.RetConstant{Val: 0x40000},
	bpf.RetConstant{Val: 0},
}

func excluded(nets []netip.Prefix, link layers.LinkType, data []byte) bool {
	if len(nets) == 0 {
		return false
	}
	src := decode.SourceIP(link, data)
	for _, n := range nets {
		if n.Contains(src) {
			return true
		}
	}
	return false
}

func linkType(iface string) (layers.LinkType, error) {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/type")
	if err != nil {
		return 0, fmt.Errorf("unknown interface %q: %w", iface, err)
	}
	t, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, err
	}
	switch t {
	case unix.ARPHRD_ETHER, unix.ARPHRD_LOOPBACK:
		return layers.LinkTypeEthernet, nil
	case unix.ARPHRD_NONE: // tun, wireguard
		return layers.LinkTypeRaw, nil
	}
	return 0, fmt.Errorf("interface %q has unsupported link type %d (supported: Ethernet, loopback, tun)", iface, t)
}
