use std::ops::Range;

use crate::config::SplitMode;

const RECORD_HEADER_LEN: usize = 5;
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const VERSION_AND_RANDOM_LEN: usize = 2 + 32;
const EXTENSION_SERVER_NAME: u16 = 0x0000;
const NAME_TYPE_HOST_NAME: u8 = 0x00;
const TCP_FALLBACK_SPLIT_POS: usize = 2;

#[derive(Debug, Clone, Copy)]
pub struct SplitOptions {
    pub mode: SplitMode,
    /// Offset into the record payload ([`SplitMode::Record`]) or into the raw buffer
    /// ([`SplitMode::Tcp`]). Out-of-range offsets fall back to the automatic position.
    pub split_pos: Option<usize>,
}

/// Locates the SNI hostname in a buffer that starts with a complete ClientHello record.
pub fn find_sni_range(buf: &[u8]) -> Option<Range<usize>> {
    let mut record = Cursor {
        buf,
        range: client_hello_payload(buf)?,
    };
    record.skip(1)?;
    let handshake_len = record.read_u24()?;
    let mut hello = record.sub(handshake_len)?;

    hello.skip(VERSION_AND_RANDOM_LEN)?;
    let session_id_len = hello.read_u8()?;
    hello.skip(session_id_len.into())?;
    let cipher_suites_len = hello.read_u16()?;
    hello.skip(cipher_suites_len.into())?;
    let compression_methods_len = hello.read_u8()?;
    hello.skip(compression_methods_len.into())?;

    let extensions_len = hello.read_u16()?;
    let mut extensions = hello.sub(extensions_len.into())?;
    loop {
        let extension_type = extensions.read_u16()?;
        let extension_len = extensions.read_u16()?;
        let extension = extensions.sub(extension_len.into())?;
        if extension_type == EXTENSION_SERVER_NAME {
            return host_name_range(extension);
        }
    }
}

/// Splits a leading ClientHello into fragments that must be written to the socket separately.
///
/// Anything that does not start with a complete ClientHello record is returned as one unchanged
/// fragment, as is a ClientHello without SNI in record mode unless `split_pos` applies.
pub fn split_client_hello(buf: &[u8], opts: &SplitOptions) -> Vec<Vec<u8>> {
    let fragments = client_hello_payload(buf).and_then(|payload| match opts.mode {
        SplitMode::Record => split_record(buf, payload, opts.split_pos),
        SplitMode::Tcp => Some(split_tcp(buf, opts.split_pos)),
        SplitMode::None => None,
    });
    fragments.unwrap_or_else(|| vec![buf.to_vec()])
}

fn split_record(
    buf: &[u8],
    payload: Range<usize>,
    split_pos: Option<usize>,
) -> Option<Vec<Vec<u8>>> {
    let split_at = split_pos
        .filter(|pos| (1..payload.len()).contains(pos))
        .map(|pos| payload.start + pos)
        .or_else(|| sni_midpoint(buf))?;

    let content_type_and_version = &buf[..3];
    let to_record = |part: &[u8]| {
        let len = u16::try_from(part.len()).expect("part of a record with a u16 length");
        [content_type_and_version, &len.to_be_bytes(), part].concat()
    };

    let first = to_record(&buf[payload.start..split_at]);
    let mut second = to_record(&buf[split_at..payload.end]);
    second.extend_from_slice(&buf[payload.end..]);
    Some(vec![first, second])
}

fn split_tcp(buf: &[u8], split_pos: Option<usize>) -> Vec<Vec<u8>> {
    let split_at = split_pos
        .filter(|pos| (1..buf.len()).contains(pos))
        .or_else(|| sni_midpoint(buf))
        .unwrap_or(TCP_FALLBACK_SPLIT_POS);
    let (first, second) = buf.split_at(split_at);
    vec![first.to_vec(), second.to_vec()]
}

fn sni_midpoint(buf: &[u8]) -> Option<usize> {
    find_sni_range(buf).map(|sni| sni.start + sni.len() / 2)
}

fn client_hello_payload(buf: &[u8]) -> Option<Range<usize>> {
    let &[
        CONTENT_TYPE_HANDSHAKE,
        0x03,
        0x00..=0x03,
        len_hi,
        len_lo,
        ..,
    ] = buf
    else {
        return None;
    };
    let end = RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([len_hi, len_lo]));
    let payload = buf.get(RECORD_HEADER_LEN..end)?;
    (payload.first() == Some(&HANDSHAKE_CLIENT_HELLO)).then_some(RECORD_HEADER_LEN..end)
}

fn host_name_range(mut extension: Cursor) -> Option<Range<usize>> {
    let names_len = extension.read_u16()?;
    let mut names = extension.sub(names_len.into())?;
    loop {
        let name_type = names.read_u8()?;
        let name_len = names.read_u16()?;
        let name = names.sub(name_len.into())?.range;
        if name_type == NAME_TYPE_HOST_NAME {
            return (!name.is_empty()).then_some(name);
        }
    }
}

/// Bounds-checked reader that keeps positions relative to the whole buffer.
struct Cursor<'a> {
    buf: &'a [u8],
    range: Range<usize>,
}

impl<'a> Cursor<'a> {
    fn sub(&mut self, len: usize) -> Option<Cursor<'a>> {
        if len > self.range.len() {
            return None;
        }
        let start = self.range.start;
        self.range.start += len;
        Some(Cursor {
            buf: self.buf,
            range: start..start + len,
        })
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.sub(len).map(|_| ())
    }

    fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let range = self.sub(N)?.range;
        self.buf.get(range)?.try_into().ok()
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.read_array().map(u8::from_be_bytes)
    }

    fn read_u16(&mut self) -> Option<u16> {
        self.read_array().map(u16::from_be_bytes)
    }

    fn read_u24(&mut self) -> Option<usize> {
        let [hi, mid, lo] = self.read_array()?;
        Some(usize::from(hi) << 16 | usize::from(mid) << 8 | usize::from(lo))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "tagindex.example.com";
    const TRAILING: &[u8] = &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

    fn with_u16_len(body: &[u8]) -> Vec<u8> {
        let len = u16::try_from(body.len()).unwrap();
        [&len.to_be_bytes(), body].concat()
    }

    fn extension(extension_type: u16, body: &[u8]) -> Vec<u8> {
        [&extension_type.to_be_bytes()[..], &with_u16_len(body)].concat()
    }

    fn sni_extension(host: &str) -> Vec<u8> {
        let entry = [&[NAME_TYPE_HOST_NAME][..], &with_u16_len(host.as_bytes())].concat();
        extension(EXTENSION_SERVER_NAME, &with_u16_len(&entry))
    }

    fn client_hello(session_id: &[u8], cipher_suites: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend([0xAB; 32]);
        body.push(session_id.len().try_into().unwrap());
        body.extend(session_id);
        body.extend(with_u16_len(cipher_suites));
        body.extend([0x01, 0x00]);
        body.extend(with_u16_len(&extensions.concat()));

        let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let handshake = [&[HANDSHAKE_CLIENT_HELLO][..], &body_len[1..], &body].concat();
        [&[0x16, 0x03, 0x01][..], &with_u16_len(&handshake)].concat()
    }

    fn tls12_hello(host: &str) -> Vec<u8> {
        client_hello(
            &[],
            &[0xC0, 0x2F, 0xC0, 0x30, 0x00, 0x9C],
            &[
                sni_extension(host),
                extension(0x000A, &[0x00, 0x04, 0x00, 0x1D, 0x00, 0x17]),
                extension(0x000B, &[0x01, 0x00]),
                extension(0x0023, &[]),
            ],
        )
    }

    /// SNI placed after a GREASE extension and a post-quantum sized key share.
    fn tls13_hello(host: &str) -> Vec<u8> {
        let key_share = [&[0x04, 0xC4, 0x11, 0xEC, 0x04, 0xC0][..], &[0x5A; 0x04C0]].concat();
        client_hello(
            &[0xCD; 32],
            &[0x0A, 0x0A, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03],
            &[
                extension(0x0A0A, &[]),
                extension(0x0033, &key_share),
                sni_extension(host),
                extension(0x002B, &[0x02, 0x03, 0x04]),
                extension(0x0010, b"\x00\x0c\x02h2\x08http/1.1"),
            ],
        )
    }

    fn hello_without_sni() -> Vec<u8> {
        client_hello(
            &[0xCD; 32],
            &[0x13, 0x01],
            &[extension(0x002B, &[0x02, 0x03, 0x04])],
        )
    }

    fn split(buf: &[u8], mode: SplitMode, split_pos: Option<usize>) -> Vec<Vec<u8>> {
        split_client_hello(buf, &SplitOptions { mode, split_pos })
    }

    fn assert_untouched(buf: &[u8], mode: SplitMode, split_pos: Option<usize>) {
        assert_eq!(split(buf, mode, split_pos), [buf], "{mode:?}");
    }

    /// Returns the payload of the leading record and the bytes that follow it.
    fn parse_record(buf: &[u8]) -> (&[u8], &[u8]) {
        assert_eq!(buf[..3], [0x16, 0x03, 0x01]);
        let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        buf[RECORD_HEADER_LEN..].split_at(len)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    #[test]
    fn finds_sni_in_tls12_and_tls13_hellos() {
        for hello in [tls12_hello(HOST), tls13_hello(HOST)] {
            let range = find_sni_range(&hello).unwrap();
            assert_eq!(&hello[range], HOST.as_bytes());
        }
    }

    #[test]
    fn finds_sni_with_trailing_bytes() {
        let hello = tls12_hello(HOST);
        let buf = [&hello, TRAILING].concat();
        assert_eq!(find_sni_range(&buf), find_sni_range(&hello));
        assert!(find_sni_range(&buf).is_some());
    }

    #[test]
    fn finds_no_sni_when_absent_or_empty() {
        assert_eq!(find_sni_range(&hello_without_sni()), None);
        assert_eq!(find_sni_range(&tls12_hello("")), None);
    }

    #[test]
    fn rejects_non_client_hello_buffers() {
        let hello = tls12_hello(HOST);
        for (index, value) in [(0, 0x17), (1, 0x02), (2, 0x04), (RECORD_HEADER_LEN, 0x02)] {
            let mut buf = hello.clone();
            buf[index] = value;
            assert_eq!(find_sni_range(&buf), None, "byte {index}");
            assert_untouched(&buf, SplitMode::Record, None);
            assert_untouched(&buf, SplitMode::Tcp, None);
        }
    }

    #[test]
    fn leaves_every_truncation_untouched() {
        let hello = tls12_hello(HOST);
        for len in 0..hello.len() {
            let truncated = &hello[..len];
            assert_eq!(find_sni_range(truncated), None, "length {len}");
            assert_untouched(truncated, SplitMode::Record, Some(1));
            assert_untouched(truncated, SplitMode::Tcp, Some(1));
        }
    }

    #[test]
    fn rejects_inner_lengths_that_exceed_the_record() {
        let hello = tls12_hello(HOST);
        let sni_start = find_sni_range(&hello).unwrap().start;
        let handshake_len = RECORD_HEADER_LEN + 1;
        let host_len = sni_start - 2;
        let name_list_len = sni_start - 5;
        let extension_len = sni_start - 7;
        let extensions_len = sni_start - 11;
        for index in [
            handshake_len,
            host_len,
            name_list_len,
            extension_len,
            extensions_len,
        ] {
            let mut buf = hello.clone();
            buf[index] = 0xFF;
            assert_eq!(find_sni_range(&buf), None, "byte {index}");
        }
    }

    #[test]
    fn corrupted_bytes_never_panic_or_lose_data() {
        let hello = tls12_hello(HOST);
        for index in 0..hello.len() {
            for value in [0x00, 0x01, 0x7F, 0xFF] {
                let mut buf = hello.clone();
                buf[index] = value;
                assert_eq!(split(&buf, SplitMode::Tcp, None).concat(), buf);
                split(&buf, SplitMode::Record, None);
            }
        }
    }

    #[test]
    fn plain_http_is_untouched() {
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(find_sni_range(request), None);
        for mode in [SplitMode::Record, SplitMode::Tcp, SplitMode::None] {
            assert_untouched(request, mode, Some(4));
        }
    }

    #[test]
    fn none_mode_is_untouched() {
        assert_untouched(&tls13_hello(HOST), SplitMode::None, Some(4));
    }

    #[test]
    fn record_mode_reassembles_to_the_original_payload() {
        for hello in [tls12_hello(HOST), tls13_hello(HOST)] {
            let buf = [&hello, TRAILING].concat();
            let fragments = split(&buf, SplitMode::Record, None);
            assert_eq!(fragments.len(), 2);

            let (first, after_first) = parse_record(&fragments[0]);
            let (second, after_second) = parse_record(&fragments[1]);
            assert!(after_first.is_empty());
            assert_eq!(after_second, TRAILING);
            assert_eq!([first, second].concat(), hello[RECORD_HEADER_LEN..]);

            let (host_start, host_end) = HOST.as_bytes().split_at(HOST.len() / 2);
            assert!(first.ends_with(host_start));
            assert!(second.starts_with(host_end));
            assert!(!contains(&fragments.concat(), HOST.as_bytes()));
        }
    }

    #[test]
    fn record_mode_honours_split_pos_within_the_payload() {
        let hello = hello_without_sni();
        let payload = &hello[RECORD_HEADER_LEN..];
        for pos in [1, payload.len() - 1] {
            let fragments = split(&hello, SplitMode::Record, Some(pos));
            assert_eq!(parse_record(&fragments[0]).0, &payload[..pos]);
            assert_eq!(parse_record(&fragments[1]).0, &payload[pos..]);
        }
    }

    #[test]
    fn record_mode_without_sni_is_untouched() {
        assert_untouched(&hello_without_sni(), SplitMode::Record, None);
    }

    #[test]
    fn tcp_mode_splits_raw_bytes_inside_the_hostname() {
        for hello in [tls12_hello(HOST), tls13_hello(HOST)] {
            let buf = [&hello, TRAILING].concat();
            let fragments = split(&buf, SplitMode::Tcp, None);
            assert_eq!(fragments.len(), 2);
            assert_eq!(fragments.concat(), buf);
            assert!(fragments[0].ends_with(&HOST.as_bytes()[..HOST.len() / 2]));
        }
    }

    #[test]
    fn tcp_mode_uses_split_pos_or_the_fallback_offset() {
        let hello = hello_without_sni();
        for (split_pos, expected) in [(Some(9), 9), (None, TCP_FALLBACK_SPLIT_POS)] {
            let fragments = split(&hello, SplitMode::Tcp, split_pos);
            assert_eq!(fragments, [&hello[..expected], &hello[expected..]]);
        }
    }

    #[test]
    fn out_of_range_split_pos_falls_back_to_the_sni_midpoint() {
        let hello = tls12_hello(HOST);
        for mode in [SplitMode::Record, SplitMode::Tcp] {
            let automatic = split(&hello, mode, None);
            for pos in [0, hello.len(), usize::MAX] {
                assert_eq!(split(&hello, mode, Some(pos)), automatic, "{mode:?} {pos}");
            }
        }
    }
}
