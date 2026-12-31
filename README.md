<img src="assets/icon.svg" width="64" height="64" alt="">

# Teledomain

The collector of a network telescope. It records every incoming packet on an
interface into a DuckDB database, for analysis through SQL or the DuckDB MCP
server.

```
NIC ─ AF_PACKET ring ─▶ pcap spool ─ every minute ─▶ telescope.duckdb ◀─ MCP / SQL
      (kernel)          data/spool    decode + load    data/
```

DuckDB lets only one process open a file while it is being written. The
collector therefore captures into small pcap segments and opens the database
only to load them. Queries never hold up capture, and a crash cannot damage
the database: unfinished segments are recovered at the next start.

## Run

Capture needs Linux and root or `CAP_NET_RAW`. libpcap is not needed.

```sh
go build ./cmd/teledomain        # needs a C compiler, for DuckDB and AF_PACKET
sudo ./teledomain capture -i eth0
```

Or with Docker:

```sh
docker build -t teledomain .
docker run -d --name teledomain --restart unless-stopped \
  --network host --cap-add NET_RAW \
  -v "$PWD/data:/var/lib/teledomain/data" \
  teledomain capture -i eth0
```

To run it on a small Azure VM with the database in a storage account, see
[deploy/azure](deploy/azure/README.md).

The collector exits when it can no longer capture, for example when the
interface goes down, so run it under something that restarts it.

Useful flags (`capture -h` lists all):

| Flag | Purpose |
|---|---|
| `-exclude-net 203.0.113.9` | Do not store traffic from this source, such as your own SSH sessions. Repeatable. |
| `-promisc` | Also capture frames for other hosts; needed on a mirror port. |
| `-ring-mb 256` | Larger kernel buffer, if `segments.kernel_drops` is not 0. |
| `-archive data/pcap` | Keep the pcap files after loading. |

Existing captures (classic pcap, not pcapng) can be loaded on any platform:

```sh
./teledomain import -db data/telescope.duckdb capture.pcap
```

## Answer DNS queries

Set `TELEDOMAIN_DNS_IP` to make `capture` also answer DNS queries (UDP and
TCP, over IPv4), so that visitors looking up a name end up at this machine:

```sh
sudo TELEDOMAIN_DNS_IP=203.0.113.10 TELEDOMAIN_DNS_DOMAINS=example.org \
  ./teledomain capture -i eth0
```

| Variable | Purpose |
|---|---|
| `TELEDOMAIN_DNS_IP` | IPv4 address to answer with. DNS is off when this is not set. |
| `TELEDOMAIN_DNS_DOMAINS` | Comma-separated domains to answer for, each including all subdomains. Other names are refused. When not set, every name is answered. |
| `TELEDOMAIN_DNS_LISTEN` | Address to listen on, default `:53`. |

An A query returns the address. An MX record can only contain a host name, so an
MX query returns the queried name itself, together with its A record. NS
and SOA queries for a domain name `ns1` and `ns2` under that domain. Other record
types get an empty answer.

- Resolvers only ask this server once the domain is delegated to it: at your
  registrar, register `ns1` and `ns2` under the domain with this address, and set
  them as its name servers.
- If port 53 is already in use, it is often by systemd-resolved. Set
  `TELEDOMAIN_DNS_LISTEN` to the interface's own address, such as
  `10.0.0.5:53`. Behind NAT that differs from the public address.
- Queries are stored like all other traffic. The replies are outgoing, so they
  are not.

## Set up the sensor

**Keep it silent.** The host's kernel answers probes with TCP resets and ICMP
errors, which makes this an interactive sensor rather than a passive one. Drop
incoming traffic in the firewall; the collector sees packets before the
firewall does. With nftables, where `eth0` is the telescope interface and you
manage the host **through another interface**:

```
table inet telescope {
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "eth0" drop
    }
}
```

To answer DNS queries, add
`iifname "eth0" meta l4proto { tcp, udp } th dport 53 accept` above the drop rule. The sensor is then no longer passive on that port.

This also blocks SSH on `eth0`, so allow your own address first if that is your
only way in.

**Turn off receive offloading**, or the kernel merges TCP segments before they
are captured: `ethtool -K eth0 gro off lro off`.

**Watch the disk.** Nothing is deleted automatically.

## Database

| Object | Content |
|---|---|
| `packets` | One row per packet: timestamp (UTC, ns), link/network/transport header fields, and the complete frame in `raw`. |
| `packet_payloads` | View of `packets` with a `payload` column. |
| `segments` | One row per capture interval, with packet and drop counts. Distinguishes "no traffic" from "not capturing". |

Only headers up to TCP/UDP/ICMP are decoded. Malformed packets are stored too,
with `decode_error` set. Because `raw` is complete, protocol processors written
later can run over all data collected so far, using `(segment_id, seq)` to refer
to packets. Columns are documented in the database itself:
`SELECT column_name, comment FROM duckdb_columns() WHERE table_name = 'packets'`.

```sql
-- What is being probed?
SELECT ip_proto, dst_port, count(*) AS packets, count(DISTINCT src_ip) AS sources
FROM packets GROUP BY ALL ORDER BY sources DESC LIMIT 20;

-- Which payloads deserve a protocol processor?
SELECT dst_port, payload[1:16] AS prefix, count(*) AS packets, count(DISTINCT src_ip) AS sources
FROM packet_payloads WHERE payload_len > 0 GROUP BY ALL ORDER BY packets DESC LIMIT 50;
```

## DuckDB MCP server

`.mcp.json` configures
[mcp-server-motherduck](https://github.com/motherduckdb/mcp-server-motherduck)
read-only on `data/telescope.duckdb`; set `TELEDOMAIN_DB` to use another file.
The database must exist first.

- A query that coincides with a load fails with "Could not set lock on file".
  Run it again.
- Payloads are written by strangers and may contain text aimed at the model
  reading them. The configuration blocks the server from reading other files or
  the network; keep that in mind before giving the same session other tools.
- The server uses DuckDB 1.5.6, and so does the driver pinned in `go.mod`
  (`v2.10506.0`). Upgrade them together: newer DuckDB versions can write files
  that older ones cannot read.

## Develop

`go test ./...` runs everywhere. Live capture only builds on Linux.
