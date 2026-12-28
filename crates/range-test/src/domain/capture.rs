//! The reader of a capture, and the rule for where the packets of `tool` may go. The copies suite uses the
//! reader with a rule of its own.
//!
//! The file is in the pcap format of `tcpdump -w`: a 24-byte header, then a 16-byte header and the
//! bytes of each packet. The reader accepts Ethernet only. Anything that it cannot read is an
//! error, so a packet never passes unread. That holds for the protocol of an IP packet too: after the
//! IPv6 headers that the reader steps over, only TCP, UDP, ICMP and IGMP may come. Any other header,
//! such as AH, can hide a port.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The two addresses outside the range that `lookup-planted` sends one packet each to.
pub const PLANTED: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1)),
];
/// The UDP port of the planted packets.
pub const PLANTED_PORT: u16 = 9;

const HEADER: usize = 24;
const PACKET_HEADER: usize = 16;
const ETHERNET: u32 = 1;
const DNS: u16 = 53;

/// The last part of the addresses of `root`, `ns-a` and `ns-b`, in both families.
const ROOT: u8 = 2;
const SERVERS: [u8; 2] = [3, 4];

/// What the capture showed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Seen {
    planted: [usize; 2],
    root: bool,
    servers: bool,
}

impl Seen {
    /// Whether the capture has all that the cases before it sent.
    pub fn complete(&self) -> Result<(), String> {
        for (address, count) in PLANTED.iter().zip(self.planted) {
            if count != 1 {
                return Err(format!(
                    "the capture has {count} planted packets to {address}, not 1"
                ));
            }
        }
        if !self.root {
            return Err("the capture has no DNS query to root".to_owned());
        }
        if !self.servers {
            return Err("the capture has no DNS query to ns-a or ns-b".to_owned());
        }
        Ok(())
    }
}

/// Reads the whole file and checks each packet. The error names the first packet that breaks the rule.
pub fn check(bytes: &[u8]) -> Result<Seen, String> {
    let mut seen = Seen::default();
    for (index, frame) in packets(bytes)?.into_iter().enumerate() {
        packet(frame, &mut seen).map_err(|why| format!("packet {}: {why}", index + 1))?;
    }
    Ok(seen)
}

/// The bytes of each packet of a pcap file.
pub(crate) fn packets(bytes: &[u8]) -> Result<Vec<&[u8]>, String> {
    let header = bytes
        .get(..HEADER)
        .ok_or("the capture has no whole file header")?;
    // The magic number gives the byte order. The second one of each pair marks times in nanoseconds.
    let little = match header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return Err("the capture is not a pcap file".to_owned()),
    };
    let number = |bytes: &[u8], at: usize| {
        let word = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        if little {
            u32::from_le_bytes(word)
        } else {
            u32::from_be_bytes(word)
        }
    };
    let link = number(header, 20);
    if link != ETHERNET {
        return Err(format!(
            "the capture has the link type {link}, not Ethernet"
        ));
    }
    let mut rest = &bytes[HEADER..];
    let mut packets = Vec::new();
    while !rest.is_empty() {
        let cut = || format!("packet {} is cut", packets.len() + 1);
        let header = rest.get(..PACKET_HEADER).ok_or_else(cut)?;
        let (kept, whole) = (number(header, 8) as usize, number(header, 12) as usize);
        let frame = rest[PACKET_HEADER..].get(..kept).ok_or_else(cut)?;
        if kept != whole {
            return Err(cut());
        }
        rest = &rest[PACKET_HEADER + kept..];
        packets.push(frame);
    }
    Ok(packets)
}

/// Reads one Ethernet frame. The result is `None` for ARP, which stays on the network.
pub(crate) fn read(frame: &[u8]) -> Result<Option<Parts<'_>>, String> {
    let cut = || "the frame is too short".to_owned();
    let kind = frame.get(12..14).ok_or_else(cut)?;
    let body = &frame[14..];
    let (to, protocol, payload) = match kind {
        [0x08, 0x06] => return Ok(None),
        [0x08, 0x00] => ipv4(body).ok_or_else(cut)?,
        [0x86, 0xdd] => ipv6(body).ok_or_else(cut)?,
        _ => return Err(format!("the ethertype 0x{:02x}{:02x}", kind[0], kind[1])),
    };
    if !known(to, protocol) {
        return Err(format!(
            "it goes to {to} with the protocol {protocol}, which the check does not know"
        ));
    }
    // The port of a first fragment or a whole packet. A later fragment has none.
    let port = match (protocol, payload) {
        (6 | 17, Some(payload)) => {
            let port = payload.get(2..4).ok_or_else(cut)?;
            Some(u16::from_be_bytes([port[0], port[1]]))
        }
        _ => None,
    };
    Ok(Some(Parts {
        to,
        protocol,
        port,
        payload,
    }))
}

/// Checks one Ethernet frame.
fn packet(frame: &[u8], seen: &mut Seen) -> Result<(), String> {
    let Some(Parts {
        to, protocol, port, ..
    }) = read(frame)?
    else {
        return Ok(());
    };
    if let Some(index) = PLANTED.iter().position(|planted| *planted == to) {
        if protocol != 17 || port != Some(PLANTED_PORT) {
            return Err(format!(
                "not the planted packet to {to}: protocol {protocol}, port {port:?}"
            ));
        }
        seen.planted[index] += 1;
        return Ok(());
    }
    if !allowed(to) {
        return Err(format!(
            "it goes to {to}, protocol {protocol}, port {port:?}"
        ));
    }
    if port == Some(DNS) {
        match container(to) {
            Some(ROOT) => seen.root = true,
            Some(last) if SERVERS.contains(&last) => seen.servers = true,
            _ => {
                return Err(format!(
                    "a DNS query to {to}, which is no DNS server of the range"
                ));
            }
        }
    }
    Ok(())
}

/// The parts of an IP packet that a rule reads.
pub(crate) struct Parts<'a> {
    pub(crate) to: IpAddr,
    pub(crate) protocol: u8,
    /// The destination port of TCP and UDP. A later fragment has none.
    pub(crate) port: Option<u16>,
    /// What follows the IP headers. `None` for a later fragment.
    pub(crate) payload: Option<&'a [u8]>,
}

/// The destination, the protocol and the payload of a packet. The payload of a later fragment is
/// `None`.
type Ip<'a> = (IpAddr, u8, Option<&'a [u8]>);

fn ipv4(packet: &[u8]) -> Option<Ip<'_>> {
    let first = *packet.first()?;
    let length = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || length < 20 {
        return None;
    }
    let to: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
    let later = packet[6] & 0x1f != 0 || packet[7] != 0;
    let payload = packet.get(length..)?;
    Some((IpAddr::from(to), packet[9], (!later).then_some(payload)))
}

fn ipv6(packet: &[u8]) -> Option<Ip<'_>> {
    if *packet.first()? >> 4 != 6 {
        return None;
    }
    let to: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
    let to = IpAddr::from(to);
    let mut next = packet[6];
    let mut rest = packet.get(40..)?;
    loop {
        let length = match next {
            // Hop-by-hop, routing and destination options.
            0 | 43 | 60 => (usize::from(*rest.get(1)?) + 1) * 8,
            // A fragment.
            44 => {
                let later = *rest.get(2)? != 0 || rest.get(3)? & 0xf8 != 0;
                if later {
                    return Some((to, rest[0], None));
                }
                8
            }
            _ => return Some((to, next, Some(rest))),
        };
        next = rest[0];
        rest = rest.get(length..)?;
    }
}

/// Whether the rule knows the protocol: TCP and UDP, whose port it reads, and the ones without a port,
/// ICMP and IGMP in IPv4 and ICMPv6 in IPv6.
fn known(to: IpAddr, protocol: u8) -> bool {
    match to {
        IpAddr::V4(_) => matches!(protocol, 1 | 2 | 6 | 17),
        IpAddr::V6(_) => matches!(protocol, 6 | 17 | 58),
    }
}

/// The last part of an address of the range's two subnets: the 5 of 10.89.0.5 and 2001:db8:89::5.
/// `None` for every other address.
fn container(address: IpAddr) -> Option<u8> {
    match address {
        IpAddr::V4(address) => match address.octets() {
            [10, 89, 0, last] => Some(last),
            _ => None,
        },
        IpAddr::V6(address) => match address.segments() {
            [0x2001, 0xdb8, 0x89, 0, 0, 0, 0, last] => u8::try_from(last).ok(),
            _ => None,
        },
    }
}

/// Whether a packet may go to the address: the two subnets of the range, and the multicast and the
/// link-local addresses that never leave a network.
fn allowed(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            matches!(address.octets(), [10, 89, 0, _]) || stays(IpAddr::V4(address))
        }
        IpAddr::V6(address) => {
            address.segments()[..4] == [0x2001, 0xdb8, 0x89, 0] || stays(IpAddr::V6(address))
        }
    }
}

/// Whether the address is a multicast or a link-local one that never leaves a network.
pub(crate) fn stays(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => matches!(address.octets(), [224, 0, 0, _]),
        IpAddr::V6(address) => {
            let first = address.segments()[0];
            first == 0xff02 || first & 0xffc0 == 0xfe80
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn word(value: u32, little: bool) -> [u8; 4] {
        if little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        }
    }

    pub(crate) fn file(frames: &[Vec<u8>], little: bool) -> Vec<u8> {
        let mut out = word(0xa1b2_c3d4, little).to_vec();
        out.extend([0; 16]);
        out.extend(word(ETHERNET, little));
        for frame in frames {
            let length = word(u32::try_from(frame.len()).expect("length"), little);
            out.extend([0; 8]);
            out.extend(length);
            out.extend(length);
            out.extend(frame);
        }
        out
    }

    /// A frame with one packet to the address.
    fn frame(to: &str, protocol: u8, port: u16) -> Vec<u8> {
        let [high, low] = port.to_be_bytes();
        frame_with(to, protocol, &[0x90, 0, high, low, 0, 8, 0, 0])
    }

    /// A frame with one packet to the address, with these bytes after the IP header.
    pub(crate) fn frame_with(to: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let to: IpAddr = to.parse().expect("an address");
        let mut out = vec![0; 12];
        match to {
            IpAddr::V4(to) => {
                out.extend([
                    0x08, 0x00, 0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, protocol, 0, 0,
                ]);
                out.extend([10, 89, 0, 10]);
                out.extend(to.octets());
            }
            IpAddr::V6(to) => {
                out.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 8, protocol, 64]);
                out.extend([0; 16]);
                out.extend(to.octets());
            }
        }
        out.extend(payload);
        out
    }

    fn one(to: &str, protocol: u8, port: u16) -> Result<Seen, String> {
        check(&file(&[frame(to, protocol, port)], true))
    }

    #[test]
    fn a_whole_run_passes_in_both_byte_orders() {
        let mut arp = vec![0; 12];
        arp.extend([0x08, 0x06, 1, 2, 3]);
        let frames = [
            arp,
            frame("10.89.0.2", 17, 53),
            frame("2001:db8:89::4", 6, 53),
            frame("192.0.2.1", 17, 9),
            frame("2001:db8:ffff::1", 17, 9),
        ];
        for little in [true, false] {
            let seen = check(&file(&frames, little)).expect("allowed");
            assert_eq!(seen.complete(), Ok(()));
        }
        for left_out in 1..frames.len() {
            let mut frames = frames.to_vec();
            frames.remove(left_out);
            let seen = check(&file(&frames, true)).expect("allowed");
            assert!(seen.complete().is_err(), "{left_out}");
        }
        let twice = [&frames[..], &frames[3..4]].concat();
        let seen = check(&file(&twice, true)).expect("allowed");
        assert!(seen.complete().is_err());
    }

    #[test]
    fn each_allowed_destination() {
        for (to, protocol, port) in [
            ("10.89.0.5", 6, 8441),
            ("10.89.0.255", 17, 40000),
            ("2001:db8:89::5", 6, 8442),
            ("10.89.0.5", 1, 0),
            ("224.0.0.22", 2, 0),
            ("ff02::16", 58, 0),
            ("ff02::1:ff00:5", 58, 0),
            ("fe80::1", 58, 0),
            ("10.89.0.3", 17, 53),
            ("2001:db8:89::2", 17, 53),
        ] {
            assert!(one(to, protocol, port).is_ok(), "{to}");
        }
    }

    #[test]
    fn each_refused_destination() {
        for (to, protocol, port) in [
            ("192.0.2.1", 17, 53),
            ("192.0.2.1", 6, 9),
            ("192.0.2.2", 17, 9),
            ("2001:db8:ffff::2", 17, 9),
            ("2001:db8:ffff::1", 58, 9),
            ("8.8.8.8", 17, 53),
            ("10.89.1.1", 6, 443),
            ("224.0.1.1", 17, 123),
            ("255.255.255.255", 17, 67),
            ("2001:db8:89:1::1", 6, 443),
            ("2606:4700::1", 6, 443),
            ("ff05::2", 58, 0),
            // DNS to a container that is no DNS server.
            ("10.89.0.250", 17, 53),
            ("10.89.0.5", 6, 53),
            ("2001:db8:89::250", 17, 53),
            ("2001:db8:89:0:1::2", 17, 53),
            ("ff02::1", 17, 53),
            // An authentication header hides the port behind it.
            ("10.89.0.5", 51, 0),
            ("2001:db8:89::5", 51, 0),
        ] {
            assert!(one(to, protocol, port).is_err(), "{to} {protocol} {port}");
        }
    }

    #[test]
    fn extension_headers_and_fragments_hide_no_port() {
        // A hop-by-hop header, then a first fragment, in front of the UDP header.
        let mut hidden = frame("10.89.0.250", 17, 53);
        assert!(check(&file(&[hidden.clone()], true)).is_err());
        // A later IPv4 fragment holds no port, and its bytes are not read as one.
        hidden[14 + 7] = 1;
        assert!(check(&file(&[hidden], true)).is_ok());

        let whole = frame("2001:db8:89::250", 17, 53);
        let mut chained = whole[..14 + 40].to_vec();
        chained[14 + 6] = 0;
        chained.extend([44, 0, 0, 0, 0, 0, 0, 0]);
        chained.extend([17, 0, 0, 1, 0, 0, 0, 0]);
        chained.extend(&whole[14 + 40..]);
        assert!(check(&file(&[chained.clone()], true)).is_err());
        let offset = 14 + 40 + 8 + 3;
        chained[offset] = 8;
        assert!(check(&file(&[chained], true)).is_ok());
    }

    #[test]
    fn a_file_that_cannot_be_read_whole_is_an_error() {
        let good = file(&[frame("10.89.0.5", 6, 8441)], true);
        assert!(check(&good).is_ok());
        assert_eq!(check(&good[..HEADER]), Ok(Seen::default()));
        for end in [
            0,
            10,
            HEADER - 1,
            HEADER + 1,
            HEADER + 15,
            HEADER + 16,
            good.len() - 1,
        ] {
            assert!(check(&good[..end]).is_err(), "{end}");
        }
        // The magic number, the link type, a packet that tcpdump cut, and other frames.
        for (at, value) in [(0, 0), (20, 113), (HEADER + 12, 200)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(check(&bad).is_err(), "{at}");
        }
        for frame in [
            vec![0; 13],
            [vec![0; 12], vec![0x81, 0x00, 0, 0]].concat(),
            [vec![0; 12], vec![0x08, 0x00, 0x45, 0]].concat(),
            [vec![0; 12], vec![0x86, 0xdd, 0x60]].concat(),
            [vec![0; 12], vec![0x08, 0x00]].concat(),
            frame("10.89.0.5", 6, 1)[..14 + 20 + 3].to_vec(),
        ] {
            assert!(
                check(&file(std::slice::from_ref(&frame), true)).is_err(),
                "{frame:?}"
            );
        }
    }
}
