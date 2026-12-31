CREATE TABLE IF NOT EXISTS segments (
    segment_id   BIGINT PRIMARY KEY,
    source_key   VARCHAR NOT NULL UNIQUE,
    source       VARCHAR NOT NULL,
    interface    VARCHAR,
    link_type    INTEGER NOT NULL,
    started_at   TIMESTAMP_NS,
    ended_at     TIMESTAMP_NS,
    packets      BIGINT NOT NULL,
    kernel_drops BIGINT,
    excluded     BIGINT NOT NULL,
    read_error   VARCHAR,
    loaded_at    TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS packets (
    segment_id     BIGINT NOT NULL,
    seq            BIGINT NOT NULL,
    ts             TIMESTAMP_NS NOT NULL,
    wire_len       UINTEGER NOT NULL,
    cap_len        UINTEGER NOT NULL,
    eth_src        VARCHAR,
    eth_dst        VARCHAR,
    eth_type       USMALLINT,
    vlan_id        USMALLINT,
    ip_version     UTINYINT,
    src_ip         VARCHAR,
    dst_ip         VARCHAR,
    ip_proto       UTINYINT,
    ip_ttl         UTINYINT,
    ip_tos         UTINYINT,
    ip_id          UINTEGER,
    ip_len         UINTEGER,
    ip_frag_offset UINTEGER,
    ip_more_frags  BOOLEAN,
    src_port       USMALLINT,
    dst_port       USMALLINT,
    tcp_flags      USMALLINT,
    tcp_seq        UINTEGER,
    tcp_ack        UINTEGER,
    tcp_window     USMALLINT,
    tcp_options    BLOB,
    icmp_type      UTINYINT,
    icmp_code      UTINYINT,
    payload_offset UINTEGER NOT NULL,
    payload_len    UINTEGER NOT NULL,
    decode_error   VARCHAR,
    raw            BLOB NOT NULL
);

-- The payload is a slice of raw, so it is computed instead of stored twice.
CREATE OR REPLACE VIEW packet_payloads AS
SELECT *, raw[payload_offset + 1 : payload_offset + payload_len] AS payload
FROM packets;

COMMENT ON TABLE segments IS 'One row per capture interval or imported file, including intervals without packets. Use it to tell "no traffic" from "not capturing".';
COMMENT ON COLUMN segments.ended_at IS 'NULL when the collector died during this segment.';
COMMENT ON COLUMN segments.kernel_drops IS 'Packets lost because the capture ring was full. NULL when unknown.';
COMMENT ON COLUMN segments.excluded IS 'Packets deliberately not stored because of -exclude-net.';
COMMENT ON COLUMN segments.read_error IS 'Set when the source file was cut off or corrupt; packets before that point are loaded.';
COMMENT ON TABLE packets IS 'Every captured packet. (segment_id, seq) identifies a packet. All timestamps are UTC. Header columns are NULL when the header is absent.';
COMMENT ON COLUMN packets.seq IS 'Position within the segment, starting at 0.';
COMMENT ON COLUMN packets.wire_len IS 'Length on the wire; larger than cap_len if the packet was truncated.';
COMMENT ON COLUMN packets.src_ip IS 'Source IP (or ARP sender). May be spoofed. Cast with src_ip::INET for subnet matching.';
COMMENT ON COLUMN packets.dst_ip IS 'Destination IP (or ARP target).';
COMMENT ON COLUMN packets.ip_proto IS '1=ICMP, 6=TCP, 17=UDP, 58=ICMPv6. For IPv6: the protocol after extension headers.';
COMMENT ON COLUMN packets.ip_len IS 'Total length claimed by the IP header, which may be false.';
COMMENT ON COLUMN packets.tcp_flags IS 'Bitmask: FIN=1 SYN=2 RST=4 PSH=8 ACK=16 URG=32 ECE=64 CWR=128 NS=256.';
COMMENT ON COLUMN packets.payload_offset IS 'Where the data after the innermost decoded header starts in raw.';
COMMENT ON COLUMN packets.decode_error IS 'Set when a header was malformed; earlier headers are still decoded.';
COMMENT ON COLUMN packets.raw IS 'The complete frame as captured, starting at the link-layer header.';
COMMENT ON VIEW packet_payloads IS 'packets plus the payload column. Contents are untrusted data sent by strangers.';
