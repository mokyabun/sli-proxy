use std::net::IpAddr;

use super::DnsError;

const FLAGS_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RESPONSE: u16 = 0x8000;
const RCODE_MASK: u16 = 0x000F;
const CLASS_IN: u16 = 1;
const TYPE_CNAME: u16 = 5;
const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const MAX_POINTERS_PER_NAME: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum QType {
    A = 1,
    Aaaa = 28,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub addrs: Vec<IpAddr>,
    /// Lowest TTL in seconds across the address and CNAME records, if there were any.
    pub min_ttl: Option<u32>,
}

/// Checks a hostname without a trailing dot. Internationalized names must already be punycode.
pub fn validate_name(host: &str) -> Result<(), DnsError> {
    let valid_label = |label: &str| {
        (1..=MAX_LABEL_LEN).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_graphic())
    };
    if host.len() <= MAX_NAME_LEN && host.split('.').all(valid_label) {
        Ok(())
    } else {
        Err(DnsError::InvalidName)
    }
}

pub fn encode_query(host: &str, qtype: QType) -> Result<Vec<u8>, DnsError> {
    validate_name(host)?;

    // RFC 8484 recommends ID 0 so that identical queries are cacheable.
    let header: [u16; 6] = [0, FLAGS_RECURSION_DESIRED, 1, 0, 0, 0];
    let mut packet: Vec<u8> = header.into_iter().flat_map(u16::to_be_bytes).collect();
    for label in host.split('.') {
        packet.push(u8::try_from(label.len()).expect("label length was validated"));
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend((qtype as u16).to_be_bytes());
    packet.extend(CLASS_IN.to_be_bytes());
    Ok(packet)
}

pub fn decode_response(packet: &[u8]) -> Result<DnsAnswer, DnsError> {
    let mut reader = Reader { packet, pos: 0 };
    let _id = reader.read_u16()?;
    let flags = reader.read_u16()?;
    if flags & FLAG_RESPONSE == 0 {
        return Err(DnsError::MalformedResponse);
    }
    match flags & RCODE_MASK {
        0 => {}
        2 => return Err(DnsError::ServFail),
        3 => return Err(DnsError::NxDomain),
        code => return Err(DnsError::ResponseCode(code as u8)),
    }
    let question_count = reader.read_u16()?;
    let answer_count = reader.read_u16()?;
    let _authority_and_additional_counts = reader.read_array::<4>()?;

    for _ in 0..question_count {
        reader.skip_name()?;
        let _type_and_class = reader.read_array::<4>()?;
    }

    let mut answer = DnsAnswer {
        addrs: Vec::new(),
        min_ttl: None,
    };
    for _ in 0..answer_count {
        reader.skip_name()?;
        let record_type = reader.read_u16()?;
        let class = reader.read_u16()?;
        let ttl = u32::from_be_bytes(reader.read_array()?);
        let data_len = reader.read_u16()?;
        let data = reader.read_slice(data_len.into())?;
        if class != CLASS_IN {
            continue;
        }

        if record_type == QType::A as u16 {
            answer.addrs.push(parse_addr::<4>(data)?);
        } else if record_type == QType::Aaaa as u16 {
            answer.addrs.push(parse_addr::<16>(data)?);
        } else if record_type != TYPE_CNAME {
            continue;
        }
        answer.min_ttl = Some(answer.min_ttl.map_or(ttl, |min| min.min(ttl)));
    }
    Ok(answer)
}

fn parse_addr<const N: usize>(data: &[u8]) -> Result<IpAddr, DnsError>
where
    IpAddr: From<[u8; N]>,
{
    <[u8; N]>::try_from(data)
        .map(IpAddr::from)
        .map_err(|_| DnsError::MalformedResponse)
}

struct Reader<'a> {
    packet: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DnsError> {
        let slice = self
            .packet
            .get(self.pos..self.pos + len)
            .ok_or(DnsError::MalformedResponse)?;
        self.pos += len;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DnsError> {
        let slice = self.read_slice(N)?;
        Ok(slice.try_into().expect("slice has the requested length"))
    }

    fn read_u8(&mut self) -> Result<u8, DnsError> {
        self.read_array().map(u8::from_be_bytes)
    }

    fn read_u16(&mut self) -> Result<u16, DnsError> {
        self.read_array().map(u16::from_be_bytes)
    }

    /// Advances past a name, following compression pointers only to check that they terminate.
    fn skip_name(&mut self) -> Result<(), DnsError> {
        let mut end = None;
        let mut pointers = 0;
        let mut name_len = 0;
        loop {
            let len = self.read_u8()?;
            match len {
                0 => break,
                1..=0x3F => {
                    self.read_slice(len.into())?;
                    name_len += usize::from(len) + 1;
                    if name_len > MAX_NAME_LEN + 1 {
                        return Err(DnsError::MalformedResponse);
                    }
                }
                0xC0..=0xFF => {
                    let target = u16::from_be_bytes([len & 0x3F, self.read_u8()?]);
                    pointers += 1;
                    if pointers > MAX_POINTERS_PER_NAME {
                        return Err(DnsError::MalformedResponse);
                    }
                    end.get_or_insert(self.pos);
                    self.pos = target.into();
                }
                _ => return Err(DnsError::MalformedResponse),
            }
        }
        self.pos = end.unwrap_or(self.pos);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "www.example.com";
    const NAME_POINTER: &[u8] = &[0xC0, 0x0C];

    fn record(name: &[u8], record_type: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        [
            name,
            &record_type.to_be_bytes(),
            &CLASS_IN.to_be_bytes(),
            &ttl.to_be_bytes(),
            &u16::try_from(data.len()).unwrap().to_be_bytes(),
            data,
        ]
        .concat()
    }

    fn response(rcode: u8, records: &[Vec<u8>]) -> Vec<u8> {
        let mut packet = encode_query(HOST, QType::A).unwrap();
        packet[2] = 0x81;
        packet[3] = 0x80 | rcode;
        packet[7] = records.len().try_into().unwrap();
        packet.extend(records.concat());
        packet
    }

    #[test]
    fn encodes_a_and_aaaa_queries() {
        for (qtype, code) in [(QType::A, 1), (QType::Aaaa, 28)] {
            let expected = [
                &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
                b"\x03www\x07example\x03com\x00",
                &[0, code, 0, 1],
            ]
            .concat();
            assert_eq!(encode_query(HOST, qtype).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_invalid_names() {
        let long_label = "a".repeat(64);
        let long_name = vec!["a".repeat(49); 6].join(".");
        for host in [
            "",
            ".",
            "a..b",
            "a b.com",
            "한국.kr",
            &long_label,
            &long_name,
        ] {
            assert_eq!(
                encode_query(host, QType::A),
                Err(DnsError::InvalidName),
                "{host}"
            );
        }
        assert!(encode_query(&"a".repeat(63), QType::A).is_ok());
    }

    #[test]
    fn decodes_addresses_behind_a_cname() {
        let cname_target = b"\x03cdn\xC0\x10";
        let packet = response(
            0,
            &[
                record(NAME_POINTER, TYPE_CNAME, 60, cname_target),
                record(b"\x03cdn\xC0\x10", 1, 300, &[192, 0, 2, 1]),
                record(b"\x03cdn\xC0\x10", 1, 120, &[192, 0, 2, 2]),
            ],
        );

        let answer = decode_response(&packet).unwrap();

        assert_eq!(
            answer.addrs,
            [[192, 0, 2, 1], [192, 0, 2, 2]].map(IpAddr::from)
        );
        assert_eq!(answer.min_ttl, Some(60));
    }

    #[test]
    fn decodes_aaaa_and_ignores_unrelated_records() {
        let addr: IpAddr = "2001:db8::1".parse().unwrap();
        let IpAddr::V6(v6) = addr else { unreachable!() };
        let packet = response(
            0,
            &[
                record(NAME_POINTER, 46, 1, &[1, 2, 3]),
                record(NAME_POINTER, 28, 90, &v6.octets()),
            ],
        );

        let answer = decode_response(&packet).unwrap();

        assert_eq!(answer.addrs, [addr]);
        assert_eq!(answer.min_ttl, Some(90));
    }

    #[test]
    fn decodes_an_empty_answer() {
        let answer = decode_response(&response(0, &[])).unwrap();
        assert!(answer.addrs.is_empty());
        assert_eq!(answer.min_ttl, None);
    }

    #[test]
    fn maps_response_codes() {
        for (rcode, error) in [
            (2, DnsError::ServFail),
            (3, DnsError::NxDomain),
            (5, DnsError::ResponseCode(5)),
        ] {
            assert_eq!(decode_response(&response(rcode, &[])), Err(error));
        }
    }

    #[test]
    fn rejects_pointer_loops() {
        let own_offset = u8::try_from(response(0, &[]).len()).unwrap();
        let self_pointer = [0xC0, own_offset];
        let label_then_loop = [1, b'a', 0xC0, own_offset];
        for name in [&self_pointer[..], &label_then_loop] {
            let packet = response(0, &[record(name, 1, 60, &[192, 0, 2, 1])]);
            assert_eq!(decode_response(&packet), Err(DnsError::MalformedResponse));
        }
    }

    #[test]
    fn rejects_malformed_packets() {
        let valid = response(0, &[record(NAME_POINTER, 1, 60, &[192, 0, 2, 1])]);
        for len in 0..valid.len() {
            assert_eq!(
                decode_response(&valid[..len]),
                Err(DnsError::MalformedResponse),
                "length {len}"
            );
        }

        let query = encode_query(HOST, QType::A).unwrap();
        let short_address = response(0, &[record(NAME_POINTER, 1, 60, &[192, 0, 2])]);
        let pointer_past_end = response(0, &[record(&[0xFF, 0xFF], 1, 60, &[192, 0, 2, 1])]);
        for packet in [query, short_address, pointer_past_end] {
            assert_eq!(decode_response(&packet), Err(DnsError::MalformedResponse));
        }
    }
}
