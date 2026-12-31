// Package store loads pcap segments into the DuckDB analysis database.
//
// DuckDB allows either one writing process or several reading ones. A Store
// should therefore be opened only for the duration of a load, leaving the file
// available to readers such as the DuckDB MCP server the rest of the time.
package store

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/duckdb/duckdb-go/v2"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/JorisRijs/teledomain/internal/decode"
	"github.com/JorisRijs/teledomain/internal/spool"
)

//go:embed schema.sql
var schema string

type Store struct {
	db   *sql.DB
	conn *sql.Conn
}

// Open opens the database for writing, retrying for up to wait while another
// process has it open.
func Open(ctx context.Context, path string, wait time.Duration) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		s, err := open(ctx, path)
		if err == nil || time.Now().After(deadline) {
			return s, err
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func open(ctx context.Context, path string) (*Store, error) {
	db, err := sql.Open("duckdb", path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	s := &Store{db: db, conn: conn}
	if _, err := conn.ExecContext(ctx, schema); err != nil {
		s.Close()
		return nil, fmt.Errorf("applying schema: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return errors.Join(s.conn.Close(), s.db.Close()) }

// Result describes a completed Load.
type Result struct {
	Packets       int64
	AlreadyLoaded bool
	// ReadError is non-nil if the file was cut off or corrupt. Packets before
	// that point have been loaded.
	ReadError error
}

// Load adds a pcap file to the database in a single transaction. key
// identifies the file: loading the same key again does nothing, which makes
// Load safe to repeat after a crash. A nil meta means the file does not come
// from our own collector; its time range is then taken from the packets.
func (s *Store) Load(ctx context.Context, path, key string, meta *spool.Meta) (res Result, err error) {
	var n int
	if err := s.conn.QueryRowContext(ctx, `SELECT count(*) FROM segments WHERE source_key = ?`, key).Scan(&n); err != nil {
		return res, err
	}
	if n > 0 {
		return Result{AlreadyLoaded: true}, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()
	pcap, err := pcapgo.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return res, fmt.Errorf("%s: not a readable pcap file: %w", path, err)
	}

	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() // no-op after Commit

	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(segment_id), 0) + 1 FROM segments`).Scan(&id); err != nil {
		return res, err
	}

	var first, last time.Time
	// The appender shares the connection, and with it the transaction.
	err = s.conn.Raw(func(c any) error {
		app, err := duckdb.NewAppenderFromConn(c.(driver.Conn), "", "packets")
		if err != nil {
			return err
		}
		var dec decode.Decoder
		for {
			if res.Packets%1024 == 0 && ctx.Err() != nil {
				app.Clear()
				return errors.Join(ctx.Err(), app.Close())
			}
			data, ci, err := pcap.ReadPacketData()
			if err == io.EOF {
				break
			}
			var pathErr *os.PathError
			if errors.As(err, &pathErr) { // I/O failure rather than bad contents
				app.Clear()
				return errors.Join(err, app.Close())
			}
			if err != nil {
				res.ReadError = err
				break
			}
			if res.Packets == 0 {
				first, last = ci.Timestamp, ci.Timestamp
			}
			if ci.Timestamp.Before(first) {
				first = ci.Timestamp
			}
			if ci.Timestamp.After(last) {
				last = ci.Timestamp
			}
			r := dec.Decode(pcap.LinkType(), data)
			if err := app.AppendRow(
				id, res.Packets, ci.Timestamp, uint32(ci.Length), uint32(ci.CaptureLength),
				str(r.EthSrc), str(r.EthDst), opt(r.EthType), opt(r.VLAN),
				opt(r.IPVersion), addr(r.SrcIP), addr(r.DstIP), opt(r.IPProto), opt(r.TTL), opt(r.TOS),
				opt(r.IPID), opt(r.IPLen), opt(r.FragOffset), opt(r.MoreFrags),
				opt(r.SrcPort), opt(r.DstPort), opt(r.TCPFlags), opt(r.TCPSeq), opt(r.TCPAck), opt(r.TCPWindow), blob(r.TCPOptions),
				opt(r.ICMPType), opt(r.ICMPCode),
				uint32(r.PayloadOffset), uint32(len(r.Payload)), str(r.Err), data,
			); err != nil {
				app.Clear()
				return errors.Join(err, app.Close())
			}
			res.Packets++
		}
		return app.Close() // flushes
	})
	if err != nil {
		return Result{}, fmt.Errorf("loading %s: %w", path, err)
	}

	var iface, started, ended, drops, readErr any
	var excluded uint64
	if meta != nil {
		iface, started, excluded = meta.Interface, meta.StartedAt, meta.Excluded
		ended, drops = opt(meta.EndedAt), opt(meta.KernelDrops)
	} else if res.Packets > 0 {
		started, ended = first, last
	}
	if res.ReadError != nil {
		readErr = res.ReadError.Error()
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO segments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, key, filepath.Base(path), iface, int32(pcap.LinkType()), started, ended,
		res.Packets, drops, excluded, readErr, time.Now().UTC(),
	); err != nil {
		return Result{}, err
	}
	if err := tx.Commit(); err != nil {
		return Result{}, err
	}
	return res, nil
}

func opt[T any](p *T) driver.Value {
	if p == nil {
		return nil
	}
	return *p
}

func str(s string) driver.Value {
	if s == "" {
		return nil
	}
	return s
}

func addr(a netip.Addr) driver.Value {
	if !a.IsValid() {
		return nil
	}
	return a.String()
}

func blob(b []byte) driver.Value {
	if len(b) == 0 {
		return nil
	}
	return b
}
