use std::net::Ipv6Addr;

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;
pub const SERVER_GROUP: Ipv6Addr = Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3);
pub const RELAY_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
pub const HOP_LIMIT: u8 = 32;

const RELAY_FORWARD: u8 = 12;
const RELAY_REPLY: u8 = 13;
const RELAY_HEADER: usize = 34;
const INTERFACE_ID: u16 = 18;
const RELAY_MESSAGE: u16 = 9;

pub fn relay_forward(
    data: &[u8],
    source: Ipv6Addr,
    source_port: u16,
    link: Ipv6Addr,
    index: u32,
) -> Option<Vec<u8>> {
    let kind = *data.first()?;
    let hops = match kind {
        2 | 7 | 10 | RELAY_REPLY => return None,
        RELAY_FORWARD
            if source_port == SERVER_PORT && data.len() >= RELAY_HEADER && data[1] < HOP_LIMIT =>
        {
            data[1] + 1
        }
        RELAY_FORWARD => return None,
        _ if source_port == CLIENT_PORT && data.len() >= 4 => 0,
        _ => return None,
    };
    if source.is_unspecified() || source.is_multicast() || source.to_ipv4_mapped().is_some() {
        return None;
    }
    let length = u16::try_from(data.len()).ok()?;
    let mut envelope = Vec::with_capacity(RELAY_HEADER + 12 + data.len());
    envelope.extend([RELAY_FORWARD, hops]);
    envelope.extend(link.octets());
    envelope.extend(source.octets());
    envelope.extend(INTERFACE_ID.to_be_bytes());
    envelope.extend(4u16.to_be_bytes());
    envelope.extend(index.to_le_bytes());
    envelope.extend(RELAY_MESSAGE.to_be_bytes());
    envelope.extend(length.to_be_bytes());
    envelope.extend(data);
    Some(envelope)
}

pub struct Reply<'a> {
    pub index: u32,
    pub peer: Ipv6Addr,
    pub port: u16,
    pub payload: &'a [u8],
}

pub fn relay_reply(data: &[u8], source_port: u16) -> Option<Reply<'_>> {
    if source_port != SERVER_PORT || data.len() < RELAY_HEADER || data[0] != RELAY_REPLY {
        return None;
    }
    let peer = Ipv6Addr::from(<[u8; 16]>::try_from(&data[18..34]).ok()?);
    if peer.is_unspecified() || peer.is_multicast() || peer.to_ipv4_mapped().is_some() {
        return None;
    }
    let mut index = None;
    let mut payload = None;
    let mut options = &data[RELAY_HEADER..];
    while !options.is_empty() {
        let [kind_hi, kind_lo, length_hi, length_lo, tail @ ..] = options else {
            return None;
        };
        let length = usize::from(u16::from_be_bytes([*length_hi, *length_lo]));
        let content = tail.get(..length)?;
        match u16::from_be_bytes([*kind_hi, *kind_lo]) {
            INTERFACE_ID if index.is_none() => {
                index = Some(u32::from_le_bytes(content.try_into().ok()?))
            }
            RELAY_MESSAGE if payload.is_none() => payload = Some(content),
            INTERFACE_ID | RELAY_MESSAGE => return None,
            _ => {}
        }
        options = &tail[length..];
    }
    let payload = payload?;
    let port = match payload {
        [RELAY_REPLY, ..] if payload.len() >= RELAY_HEADER => SERVER_PORT,
        [RELAY_REPLY, ..] => return None,
        [_, _, _, _, ..] => CLIENT_PORT,
        _ => return None,
    };
    Some(Reply {
        index: index?,
        peer,
        port,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_message_preserves_peer_address_and_interface_id() {
        let peer = "fe80::22".parse().unwrap();
        let link = "2001:db8:10::1".parse::<Ipv6Addr>().unwrap();
        let message = [1, 0xaa, 0xbb, 0xcc];
        let mut envelope = relay_forward(&message, peer, CLIENT_PORT, link, 0x01020304).unwrap();
        assert_eq!(envelope[1], 0);
        assert_eq!(envelope[2..18], link.octets());
        assert_eq!(envelope[38..42], [4, 3, 2, 1]);
        envelope[0] = RELAY_REPLY;
        let reply = relay_reply(&envelope, SERVER_PORT).unwrap();
        assert_eq!(reply.peer, peer);
        assert_eq!(reply.index, 0x01020304);
        assert_eq!(reply.payload, message);
        assert_eq!(reply.port, CLIENT_PORT);
        envelope.push(0);
        assert!(relay_reply(&envelope, SERVER_PORT).is_none());
    }

    #[test]
    fn nested_relay_uses_server_port_and_respects_hop_limit() {
        let peer = "fe80::22".parse().unwrap();
        let mut inner = [0; RELAY_HEADER];
        inner[0] = RELAY_FORWARD;
        inner[1] = HOP_LIMIT;
        assert!(relay_forward(&inner, peer, SERVER_PORT, Ipv6Addr::UNSPECIFIED, 2).is_none());
        inner[1] -= 1;
        let mut outer = relay_forward(&inner, peer, SERVER_PORT, Ipv6Addr::UNSPECIFIED, 2).unwrap();
        assert_eq!(outer[1], HOP_LIMIT);
        outer[0] = RELAY_REPLY;
        outer[46] = RELAY_REPLY;
        assert_eq!(relay_reply(&outer, SERVER_PORT).unwrap().port, SERVER_PORT);
        assert!(relay_reply(&outer, CLIENT_PORT).is_none());
    }
}
