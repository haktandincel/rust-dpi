//! DPI bypass, modelled on the working GoodbyeDPI Turkey build
//! (`-5 --set-ttl 5`):
//!
//! * A decoy copy is sent first, with a benign hostname (www.w3.org) and
//!   a low IP TTL. It dies on the way to the server but the DPI sees it.
//! * The first outgoing data packet of an HTTP / HTTPS request is cut after
//!   `FRAGMENT_SIZE` bytes, so the DPI never sees a whole TLS record header
//!   or HTTP method in one packet.
//! * The tail is sent before the head (reverse fragmentation).
//!
//! Only IPv4 + TCP is handled. Anything else is left untouched.

/// Size of the first fragment (`-f 2` in GoodbyeDPI).
const FRAGMENT_SIZE: usize = 2;

/// Default IP TTL of the decoy (`--set-ttl 5` in the working build). It must
/// be high enough to reach the DPI and low enough to die before the server.
pub const DEFAULT_FAKE_TTL: u8 = 5;

/// Benign hostname used in the decoy (inside the ClientHello bytes below).
const DECOY_HOST: &str = "www.w3.org";

/// Full TLS ClientHello from GoodbyeDPI (`fake_https_request`), SNI www.w3.org.
const FAKE_CLIENT_HELLO: &[u8] = include_bytes!("fake_client_hello.bin");

pub struct Split {
    /// Decoy: low TTL, benign hostname. Never reaches the server.
    pub fake: Vec<u8>,
    /// First `FRAGMENT_SIZE` payload bytes.
    pub head: Vec<u8>,
    /// Remaining payload, sequence number moved by `FRAGMENT_SIZE`.
    pub tail: Vec<u8>,
    pub reason: &'static str,
}

#[derive(Clone, Copy)]
enum Kind {
    Tls,
    Http,
}

/// Parses `packet` (a raw IPv4 TCP packet). If its payload is an HTTP
/// request or a TLS ClientHello, returns the decoy and the two fragments.
pub fn split_packet(packet: &[u8], fake_ttl: u8) -> Option<Split> {
    let (_, payload_start) = tcp_layout(packet)?;
    let kind = detect(&packet[payload_start..])?;

    let fake = make_fake(packet, payload_start, kind, fake_ttl);
    let (head, tail) = split_tcp_ipv4(packet, FRAGMENT_SIZE)?;

    let reason = match kind {
        Kind::Tls => "TLS SNI",
        Kind::Http => "HTTP Host",
    };
    Some(Split { fake, head, tail, reason })
}

/// Tells TLS ClientHello and HTTP requests with a Host header apart.
fn detect(payload: &[u8]) -> Option<Kind> {
    // Same test as GoodbyeDPI: a TLS handshake record starts the payload.
    // The SNI itself does not have to be in this packet.
    if payload.len() > 16
        && (payload.starts_with(&[0x16, 0x03, 0x01])
            || payload.starts_with(&[0x16, 0x03, 0x03]))
    {
        return Some(Kind::Tls);
    }
    http_host_span(payload).map(|_| Kind::Http)
}

/// For plain HTTP requests: byte range of the `Host:` value.
fn http_host_span(payload: &[u8]) -> Option<(usize, usize)> {
    const METHODS: [&[u8]; 5] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE "];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }

    let needle = b"\r\nHost: ";
    let pos = payload
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))?;

    let start = pos + needle.len();
    let end = start + payload[start..].iter().position(|&b| b == b'\r')?;

    if end - start < 2 {
        return None;
    }
    Some((start, end))
}

/// Returns (IP header length, offset of TCP payload) for IPv4/TCP packets.
fn tcp_layout(packet: &[u8]) -> Option<(usize, usize)> {
    if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return None;
    }

    // Do not touch fragmented IPv4 packets.
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3fff != 0 {
        return None;
    }

    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return None;
    }

    let data_offset = ((packet[ihl + 12] >> 4) as usize) * 4;
    if data_offset < 20 {
        return None;
    }

    let payload_start = ihl + data_offset;
    if packet.len() <= payload_start {
        return None; // no payload
    }

    Some((ihl, payload_start))
}

/// Decoy packet: the same IP/TCP headers (same sequence number), a benign
/// request as payload, and a low TTL.
fn make_fake(packet: &[u8], payload_start: usize, kind: Kind, fake_ttl: u8) -> Vec<u8> {
    let ihl = ((packet[0] & 0x0f) as usize) * 4;

    let decoy_payload = match kind {
        Kind::Tls => FAKE_CLIENT_HELLO.to_vec(),
        Kind::Http => format!("GET / HTTP/1.1\r\nHost: {DECOY_HOST}\r\n\r\n").into_bytes(),
    };

    let mut fake = packet[..payload_start].to_vec();
    fake.extend_from_slice(&decoy_payload);
    fake[8] = fake_ttl;

    fix_checksums(&mut fake, ihl);
    fake
}

/// Splits an IPv4 TCP packet into `(head, tail)`. `offset` counts bytes from
/// the start of the TCP payload. Both halves get fresh checksums.
pub fn split_tcp_ipv4(packet: &[u8], offset: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let (ihl, payload_start) = tcp_layout(packet)?;
    let payload_len = packet.len() - payload_start;
    if offset == 0 || offset >= payload_len {
        return None;
    }

    let cut = payload_start + offset;

    let mut head = packet[..cut].to_vec();

    let mut tail = Vec::with_capacity(packet.len() - offset);
    tail.extend_from_slice(&packet[..payload_start]);
    tail.extend_from_slice(&packet[cut..]);

    // Tail starts `offset` bytes later in the TCP stream.
    let seq = u32::from_be_bytes([
        packet[ihl + 4],
        packet[ihl + 5],
        packet[ihl + 6],
        packet[ihl + 7],
    ]);
    tail[ihl + 4..ihl + 8]
        .copy_from_slice(&seq.wrapping_add(offset as u32).to_be_bytes());

    // PSH belongs to the last segment only.
    head[ihl + 13] &= !0x08;

    fix_checksums(&mut head, ihl);
    fix_checksums(&mut tail, ihl);

    Some((head, tail))
}

/// Recomputes IPv4 total length, IPv4 header checksum and TCP checksum.
fn fix_checksums(pkt: &mut [u8], ihl: usize) {
    let total = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());

    pkt[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = internet_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let tcp_len = (pkt.len() - ihl) as u16;
    pkt[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);

    let mut buf = Vec::with_capacity(12 + pkt.len() - ihl);
    buf.extend_from_slice(&pkt[12..16]); // source address
    buf.extend_from_slice(&pkt[16..20]); // destination address
    buf.push(0);
    buf.push(6); // protocol = TCP
    buf.extend_from_slice(&tcp_len.to_be_bytes());
    buf.extend_from_slice(&pkt[ihl..]);

    let tcp_sum = internet_checksum(&buf);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_sum.to_be_bytes());
}

/// RFC 1071 one's complement checksum.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
/// Minimal TLS 1.2 ClientHello carrying `host` in the SNI extension.
fn client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();

    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0); // host_name type
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);

    let mut ext = Vec::new();
    ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(&sni);

    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0u8; 32]); // random
    hello.push(0); // session id length
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    hello.extend_from_slice(&[0x01, 0x00]); // compression
    hello.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    hello.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&hello);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv4 + TCP packet (PSH|ACK, seq 1000) carrying `payload`.
    fn ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[8] = 64; // TTL
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&1000u32.to_be_bytes());
        p[32] = 0x50; // data offset 5 words
        p[33] = 0x18; // PSH|ACK
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p.extend_from_slice(payload);
        fix_checksums(&mut p, 20);
        p
    }

    fn tcp_checksum_ok(pkt: &[u8]) -> bool {
        let tcp_len = (pkt.len() - 20) as u16;
        let mut buf = Vec::new();
        buf.extend_from_slice(&pkt[12..20]);
        buf.push(0);
        buf.push(6);
        buf.extend_from_slice(&tcp_len.to_be_bytes());
        buf.extend_from_slice(&pkt[20..]);
        internet_checksum(&buf) == 0
    }

    fn assert_checksums_valid(pkt: &[u8]) {
        assert_eq!(internet_checksum(&pkt[..20]), 0, "IPv4 checksum");
        assert!(tcp_checksum_ok(pkt), "TCP checksum");
    }

    fn joined(split: &Split) -> Vec<u8> {
        let mut out = split.head[40..].to_vec();
        out.extend_from_slice(&split.tail[40..]);
        out
    }

    #[test]
    fn tls_clienthello_is_cut_after_two_bytes() {
        let payload = client_hello("example.com");
        let pkt = ipv4_tcp(&payload);

        let split = split_packet(&pkt, DEFAULT_FAKE_TTL).expect("ClientHello should be split");
        assert_eq!(split.reason, "TLS SNI");

        assert_eq!(split.head.len() - 40, FRAGMENT_SIZE);
        assert_eq!(joined(&split), payload);

        // Tail starts 2 bytes later in the stream.
        let seq_tail = u32::from_be_bytes([
            split.tail[24], split.tail[25], split.tail[26], split.tail[27],
        ]);
        assert_eq!(seq_tail, 1000 + FRAGMENT_SIZE as u32);

        assert_checksums_valid(&split.head);
        assert_checksums_valid(&split.tail);
    }

    #[test]
    fn http_host_request_is_cut_after_two_bytes() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let pkt = ipv4_tcp(payload);

        let split = split_packet(&pkt, DEFAULT_FAKE_TTL).expect("HTTP request should be split");
        assert_eq!(split.reason, "HTTP Host");
        assert_eq!(joined(&split), payload);

        assert_checksums_valid(&split.head);
        assert_checksums_valid(&split.tail);
    }

    #[test]
    fn decoy_has_low_ttl_benign_host_and_valid_checksums() {
        let real_host = "example.com";
        let pkt = ipv4_tcp(&client_hello(real_host));

        let split = split_packet(&pkt, 7).unwrap();
        let fake = &split.fake;

        assert_eq!(fake[8], 7, "TTL taken from argument");
        assert_eq!(&fake[24..28], &pkt[24..28], "same sequence number");
        assert!(
            fake.windows(DECOY_HOST.len()).any(|w| w == DECOY_HOST.as_bytes()),
            "decoy carries the benign host"
        );
        assert!(
            !fake.windows(real_host.len()).any(|w| w == real_host.as_bytes()),
            "real hostname must not appear in decoy"
        );

        assert_checksums_valid(fake);
    }

    #[test]
    fn unrelated_packets_are_left_alone() {
        assert!(split_packet(&ipv4_tcp(b"hello world"), 5).is_none());
        assert!(split_packet(&ipv4_tcp(b""), 5).is_none());
    }
}
