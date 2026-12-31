// Command teledomain is the collector of a network telescope: it records all
// incoming traffic on an interface into a DuckDB database.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/JorisRijs/teledomain/internal/capture"
	"github.com/JorisRijs/teledomain/internal/dns"
	"github.com/JorisRijs/teledomain/internal/spool"
	"github.com/JorisRijs/teledomain/internal/store"
)

const usage = `Usage:
  teledomain capture -i <interface> [flags]   record incoming traffic (Linux, needs CAP_NET_RAW)
  teledomain import [-db file] <pcap>...      load existing pcap files

Run 'teledomain <command> -h' for the flags of a command.

Environment, for capture:
  TELEDOMAIN_DNS_IP       answer DNS A and MX queries with this IPv4 address (default: no DNS)
  TELEDOMAIN_DNS_DOMAINS  comma-separated domains to answer for, including subdomains (default: any)
  TELEDOMAIN_DNS_LISTEN   UDP and TCP address to listen on (default ":53")
`

const (
	defaultDB = "data/telescope.duckdb"
	// How long one load attempt waits for readers to release the database.
	lockWait = 10 * time.Second
	// How often pending segments are retried when no new ones arrive.
	retryEvery = 30 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "capture":
		err = runCapture(ctx, os.Args[2:])
	case "import":
		err = runImport(ctx, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func runCapture(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	var cfg capture.Config
	fs.StringVar(&cfg.Interface, "i", "", "interface to capture on (required)")
	fs.BoolVar(&cfg.Promiscuous, "promisc", false, "also capture frames addressed to other hosts (mirror ports)")
	fs.IntVar(&cfg.RingMB, "ring-mb", 64, "kernel ring buffer size in MiB; increase if packets are dropped")
	fs.DurationVar(&cfg.RotateEvery, "rotate-every", time.Minute, "load packets into the database at this interval")
	rotateMB := fs.Int64("rotate-mb", 256, "load earlier once this many MiB are captured")
	db := fs.String("db", defaultDB, "DuckDB database file")
	spoolPath := fs.String("spool", "data/spool", "directory for packets not yet in the database")
	archive := fs.String("archive", "", "keep the pcap files in this directory (same filesystem as -spool) instead of deleting them after loading")
	fs.Func("exclude-net", "do not store packets from this source network, e.g. your own admin address (repeatable)", func(s string) error {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, addrErr := netip.ParseAddr(s)
			if addrErr != nil {
				return err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		cfg.ExcludeNets = append(cfg.ExcludeNets, p)
		return nil
	})
	fs.Parse(args)
	if cfg.Interface == "" || fs.NArg() > 0 {
		return errors.New("usage: teledomain capture -i <interface> [flags]")
	}
	if cfg.RingMB < 1 || *rotateMB < 1 || cfg.RotateEvery < time.Second {
		return errors.New("-ring-mb and -rotate-mb must be at least 1, -rotate-every at least 1s")
	}
	cfg.RotateBytes = *rotateMB << 20

	dir, err := spool.Open(*spoolPath)
	if err != nil {
		return err
	}
	defer dir.Close()

	responder, err := dnsFromEnv()
	if err != nil {
		return err
	}

	l := loader{dir: dir, db: *db, archive: *archive, damaged: filepath.Join(*spoolPath, "damaged")}
	sealed := make(chan struct{}, 1)
	sealed <- struct{}{} // pick up segments left by a previous run
	captureDone := make(chan struct{})
	loaderDone := make(chan struct{})
	go func() {
		defer close(loaderDone)
		l.run(sealed, captureDone)
	}()

	if responder != nil {
		go responder.Serve(ctx)
	}

	err = capture.Run(ctx, cfg, dir, sealed)
	close(captureDone)
	<-loaderDone
	return err
}

// dnsFromEnv returns nil if the DNS responder is not enabled.
func dnsFromEnv() (*dns.Server, error) {
	v := os.Getenv("TELEDOMAIN_DNS_IP")
	if v == "" {
		return nil, nil
	}
	ip, err := netip.ParseAddr(v)
	if err != nil {
		return nil, fmt.Errorf("TELEDOMAIN_DNS_IP: %w", err)
	}
	listen := os.Getenv("TELEDOMAIN_DNS_LISTEN")
	if listen == "" {
		listen = ":53"
	}
	return dns.Listen(listen, ip, strings.Split(os.Getenv("TELEDOMAIN_DNS_DOMAINS"), ","))
}

// loader moves sealed segments from the spool into the database. Failures
// never affect capture: segments stay in the spool and are retried.
type loader struct {
	dir                  *spool.Dir
	db, archive, damaged string
}

func (l *loader) run(sealed, done <-chan struct{}) {
	retry := time.NewTicker(retryEvery)
	defer retry.Stop()
	for {
		stopping := false
		select {
		case <-sealed:
		case <-retry.C:
		case <-done:
			stopping = true
		}
		if err := l.loadPending(); err != nil {
			slog.Warn("loading into database failed; packets remain in the spool", "err", err)
		}
		if stopping {
			return
		}
	}
}

func (l *loader) loadPending() error {
	pending, err := l.dir.Pending()
	if err != nil || len(pending) == 0 {
		return err
	}
	ctx := context.Background() // on shutdown, finish what was captured
	st, err := store.Open(ctx, l.db, lockWait)
	if err != nil {
		return err
	}
	var errs error
	for _, path := range pending {
		if err := l.loadOne(ctx, st, path); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errors.Join(errs, st.Close())
}

func (l *loader) loadOne(ctx context.Context, st *store.Store, path string) error {
	meta, err := spool.ReadMeta(path)
	if err != nil {
		return err
	}
	res, err := st.Load(ctx, path, "spool:"+filepath.Base(path), &meta)
	if err != nil {
		return err
	}
	switch {
	case res.ReadError != nil:
		slog.Warn("segment is damaged; loaded the readable part and kept the file",
			"file", path, "packets", res.Packets, "err", res.ReadError)
		return spool.Move(path, l.damaged)
	case l.archive != "":
		return spool.Move(path, l.archive)
	}
	slog.Info("segment loaded", "packets", res.Packets)
	return spool.Remove(path)
}

func runImport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	db := fs.String("db", defaultDB, "DuckDB database file")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("usage: teledomain import [-db file] <pcap>...")
	}
	st, err := store.Open(ctx, *db, lockWait)
	if err != nil {
		return err
	}
	var errs error
	for _, path := range fs.Args() {
		key, err := contentKey(path)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		res, err := st.Load(ctx, path, key, nil)
		switch {
		case err != nil:
			errs = errors.Join(errs, err)
		case res.AlreadyLoaded:
			slog.Info("already imported, skipping", "file", path)
		case res.ReadError != nil:
			slog.Warn("file is damaged; imported the readable part", "file", path, "packets", res.Packets, "err", res.ReadError)
		default:
			slog.Info("imported", "file", path, "packets", res.Packets)
		}
	}
	return errors.Join(errs, st.Close())
}

func contentKey(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil)), nil
}
