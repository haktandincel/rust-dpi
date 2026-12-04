
use std::net::{Ipv4Addr, Ipv6Addr};

pub struct PacketInfo {
    pub source: String,
    pub destination: String,
    pub protocol: &'static str,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub size: usize,
    pub tls_sni: Option<String>,
}

pub fn analyze(packet: &[u8]) -> Option<PacketInfo> {
    if packet.is_empty() {
        return None;
    }

    let version = packet[0] >> 4;

    let (source, destination, protocol, offset) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }

            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }

            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if fragment & 0x1fff != 0 {
                return None;
            }

            let src = Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15]
            );

            let dst = Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19]
            );

            let protocol = match packet[9] {
                6 => "TCP",
                17 => "UDP",
                1 => "ICMP",
                _ => "IPv4",
            };

            (src.to_string(), dst.to_string(), protocol, ihl)
        }

        6 => {
            if packet.len() < 40 {
                return None;
            }

            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];

            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);

            let protocol = match packet[6] {
                6 => "TCP",
                17 => "UDP",
                58 => "ICMPv6",
                _ => "IPv6",
            };

            (
                Ipv6Addr::from(src).to_string(),
                Ipv6Addr::from(dst).to_string(),
                protocol,
                40,
            )
        }

        _ => return None,
    };

    let (source_port, destination_port, payload) =
        match protocol {
            "TCP" => {
                if packet.len() < offset + 20 {
                    return None;
                }

                let src = u16::from_be_bytes([
                    packet[offset],
                    packet[offset + 1],
                ]);

                let dst = u16::from_be_bytes([
                    packet[offset + 2],
                    packet[offset + 3],
                ]);

                let header_len =
                    ((packet[offset + 12] >> 4) as usize) * 4;

                if header_len < 20 ||
                    packet.len() < offset + header_len {
                    return None;
                }

                (
                    Some(src),
                    Some(dst),
                    &packet[offset + header_len..],
                )
            }

            "UDP" => {
                if packet.len() < offset + 8 {
                    return None;
                }

                let src = u16::from_be_bytes([
                    packet[offset],
                    packet[offset + 1],
                ]);

                let dst = u16::from_be_bytes([
                    packet[offset + 2],
                    packet[offset + 3],
                ]);

                (
                    Some(src),
                    Some(dst),
                    &packet[offset + 8..],
                )
            }

            _ => (None, None, &packet[offset..]),
        };

    let tls_sni = if protocol == "TCP" {
        detect_tls_sni(payload)
    } else {
        None
    };

    Some(PacketInfo {
        source,
        destination,
        protocol,
        source_port,
        destination_port,
        size: packet.len(),
        tls_sni,
    })
}

fn detect_tls_sni(data: &[u8]) -> Option<String> {
    // TLS Handshake record
    if data.len() < 9 || data[0] != 0x16 {
        return None;
    }

    let record_len =
        u16::from_be_bytes([data[3], data[4]]) as usize;

    if record_len + 5 > data.len() {
        return None;
    }

    let handshake = &data[5..5 + record_len];

    // ClientHello
    if handshake[0] != 0x01 {
        return None;
    }

    let hello_len = ((handshake[1] as usize) << 16)
        | ((handshake[2] as usize) << 8)
        | handshake[3] as usize;

    if hello_len + 4 > handshake.len() {
        return None;
    }

    let hello = &handshake[4..4 + hello_len];
    let mut pos = 34;

    // Session ID
    let session_len = *hello.get(pos)? as usize;
    pos += 1 + session_len;

    // Cipher suites
    let cipher_len = read_u16(hello, pos)? as usize;
    pos += 2 + cipher_len;

    // Compression methods
    let compression_len = *hello.get(pos)? as usize;
    pos += 1 + compression_len;

    // Extensions
    let extensions_len = read_u16(hello, pos)? as usize;
    pos += 2;

    let extensions_end = pos.checked_add(extensions_len)?;

    if extensions_end > hello.len() {
        return None;
    }

    while pos + 4 <= extensions_end {
        let ext_type = read_u16(hello, pos)?;
        let ext_len = read_u16(hello, pos + 2)? as usize;
        pos += 4;

        let end = pos.checked_add(ext_len)?;

        if end > extensions_end {
            return None;
        }

        // Server Name extension
        if ext_type == 0 {
            let list_len = read_u16(hello, pos)? as usize;
            let mut name_pos = pos + 2;
            let list_end = name_pos.checked_add(list_len)?;

            if list_end > end {
                return None;
            }

            while name_pos + 3 <= list_end {
                let name_type = hello[name_pos];
                let name_len =
                    read_u16(hello, name_pos + 1)? as usize;

                name_pos += 3;

                let name_end = name_pos.checked_add(name_len)?;

                if name_end > list_end {
                    return None;
                }

                if name_type == 0 {
                    return std::str::from_utf8(
                        &hello[name_pos..name_end]
                    )
                    .ok()
                    .map(str::to_string);
                }

                name_pos = name_end;
            }
        }

        pos = end;
    }

    None
}

fn read_u16(data: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(pos)?,
        *data.get(pos + 1)?,
    ]))
}
