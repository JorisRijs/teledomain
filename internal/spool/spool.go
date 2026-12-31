// Package spool implements the on-disk buffer between packet capture and the
// database: a directory of pcap segments, each with a JSON metadata sidecar.
//
// A segment being written is named <name>.pcap.part and is renamed to
// <name>.pcap once complete, so *.pcap files are always safe to load.
package spool

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/sys/unix"
)

const (
	partSuffix = ".part"
	pcapExt    = ".pcap"
	metaExt    = ".json"

	// maxPacket is the snap length declared in the pcap header. Packets are
	// not truncated by us; this is libpcap's own maximum.
	maxPacket      = 262144
	pcapHeaderSize = 24
)

// Meta describes one capture segment.
type Meta struct {
	Interface string    `json:"interface"`
	StartedAt time.Time `json:"started_at"`
	// EndedAt and KernelDrops are nil when the collector died before sealing
	// the segment, i.e. when they are genuinely unknown.
	EndedAt     *time.Time `json:"ended_at"`
	KernelDrops *uint64    `json:"kernel_drops"`
	// Excluded counts packets deliberately not stored (see -exclude-net).
	Excluded uint64 `json:"excluded"`
}

// Dir is a spool directory held exclusively by this process.
type Dir struct {
	path string
	lock *os.File
}

// Open creates and locks the spool, and recovers segments that a previous
// process left unsealed.
func Open(path string) (*Dir, error) {
	if err := os.MkdirAll(path, 0o750); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(path, ".lock"), os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("spool %s is in use by another collector: %w", path, err)
	}
	d := &Dir{path: path, lock: lock}
	if err := d.recover(); err != nil {
		lock.Close()
		return nil, err
	}
	return d, nil
}

func (d *Dir) Close() error { return d.lock.Close() }

func (d *Dir) recover() error {
	parts, err := filepath.Glob(filepath.Join(d.path, "*"+pcapExt+partSuffix))
	if err != nil {
		return err
	}
	for _, part := range parts {
		info, err := os.Stat(part)
		if err != nil {
			return err
		}
		if info.Size() < pcapHeaderSize {
			slog.Warn("discarding empty unsealed segment", "file", part)
			if err := Remove(strings.TrimSuffix(part, partSuffix)); err != nil {
				return err
			}
			if err := os.Remove(part); err != nil {
				return err
			}
			continue
		}
		slog.Warn("recovering unsealed segment", "file", part, "bytes", info.Size())
		if err := os.Rename(part, strings.TrimSuffix(part, partSuffix)); err != nil {
			return err
		}
	}
	return nil
}

// Pending returns sealed segments, oldest first.
func (d *Dir) Pending() ([]string, error) {
	return filepath.Glob(filepath.Join(d.path, "*"+pcapExt)) // Glob sorts; names are timestamps.
}

// ReadMeta reads the sidecar belonging to a segment.
func ReadMeta(pcapPath string) (Meta, error) {
	var m Meta
	b, err := os.ReadFile(metaPath(pcapPath))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// Remove deletes a segment and its sidecar.
func Remove(pcapPath string) error {
	return errors.Join(ignoreMissing(os.Remove(pcapPath)), ignoreMissing(os.Remove(metaPath(pcapPath))))
}

// Move moves a segment and its sidecar into dir.
func Move(pcapPath, dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	meta := metaPath(pcapPath)
	// Sidecar first: a leftover pcap is retried, a leftover sidecar is litter.
	if err := ignoreMissing(os.Rename(meta, filepath.Join(dir, filepath.Base(meta)))); err != nil {
		return err
	}
	return os.Rename(pcapPath, filepath.Join(dir, filepath.Base(pcapPath)))
}

func metaPath(pcapPath string) string { return strings.TrimSuffix(pcapPath, pcapExt) + metaExt }

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Writer is the segment currently being captured into.
type Writer struct {
	Meta    Meta
	Packets uint64
	Bytes   int64

	path string // final path, without partSuffix
	f    *os.File
	buf  *bufio.Writer
	pcap *pcapgo.Writer
}

// Create starts a new segment.
func (d *Dir) Create(iface string, link layers.LinkType) (*Writer, error) {
	now := time.Now().UTC()
	name := now.Format("20060102T150405.000000000Z") + "_" + strings.ReplaceAll(iface, "/", "_") + pcapExt
	w := &Writer{
		Meta: Meta{Interface: iface, StartedAt: now},
		path: filepath.Join(d.path, name),
	}
	// Written up front so that a recovered segment still has its metadata.
	if err := w.writeMeta(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(w.path+partSuffix, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	w.f = f
	w.buf = bufio.NewWriterSize(f, 1<<20)
	w.pcap = pcapgo.NewWriterNanos(w.buf)
	if err := errors.Join(w.pcap.WriteFileHeader(maxPacket, link), w.buf.Flush()); err != nil {
		f.Close()
		return nil, err
	}
	return w, nil
}

func (w *Writer) Write(ci gopacket.CaptureInfo, data []byte) error {
	if err := w.pcap.WritePacket(ci, data); err != nil {
		return err
	}
	w.Packets++
	w.Bytes += int64(len(data)) + 16
	return nil
}

// Flush hands buffered packets to the OS, so they survive a process crash.
func (w *Writer) Flush() error { return w.buf.Flush() }

// Seal completes the segment and makes it visible to Pending.
func (w *Writer) Seal(kernelDrops *uint64) error {
	now := time.Now().UTC()
	w.Meta.EndedAt = &now
	w.Meta.KernelDrops = kernelDrops
	if err := errors.Join(w.buf.Flush(), w.f.Sync(), w.f.Close()); err != nil {
		return err
	}
	if err := w.writeMeta(); err != nil {
		return err
	}
	return os.Rename(w.path+partSuffix, w.path)
}

func (w *Writer) writeMeta() error {
	b, err := json.Marshal(w.Meta)
	if err != nil {
		return err
	}
	tmp := metaPath(w.path) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, metaPath(w.path))
}
