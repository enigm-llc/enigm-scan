//! Signing certificates of an Android APK, read from a copy of the file the
//! phone keeps for an installed app. The APK may be hostile: every length is
//! bounded, nothing is extracted to disk and nothing in it is run.
//!
//! Android checks the APK Signature Scheme v3.1, v3 and v2 blocks, stored
//! just before the ZIP central directory, and falls back to the v1 (JAR)
//! signature in `META-INF/`. Every certificate found in any of them is
//! returned, so that an indicator published for the original key of an app
//! still matches after the app rotated to a new key.
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// Larger APKs are not read (games reach a few hundred MB; spyware does not).
pub const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SIGNING_BLOCK: u64 = 16 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY: u64 = 32 * 1024 * 1024;
const MAX_SIGNATURE_FILE: u64 = 1024 * 1024;
const MAX_CERTIFICATES: usize = 32;
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
// APKs use the ZIP32 entry count; only a bounded number of candidate
// signatures and their compressed and inflated bytes are processed.
const MAX_CENTRAL_DIRECTORY_ENTRIES: usize = u16::MAX as usize;
const MAX_JAR_SIGNATURE_ENTRIES: usize = MAX_CERTIFICATES * 8;
const MAX_JAR_SIGNATURE_BYTES: u64 = MAX_SIGNATURE_FILE * MAX_CERTIFICATES as u64;

const EOCD: u32 = 0x0605_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;
const MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// v2, v3 and v3.1 block IDs.
const SCHEMES: &[u32] = &[0x7109_871a, 0xf053_68c0, 0x1b93_ad61];

/// SHA-256 and SHA-1 of one DER-encoded X.509 certificate, lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub sha256: String,
    pub sha1: String,
}

#[derive(Clone, Default)]
struct CertificateCollector {
    certificates: Vec<Certificate>,
}

impl CertificateCollector {
    fn add(&mut self, der: &[u8]) {
        if self.is_full() {
            return;
        }
        let certificate = Certificate {
            sha256: crate::hex(&Sha256::digest(der)),
            sha1: sha1_hex(der),
        };
        if !self.certificates.contains(&certificate) {
            self.certificates.push(certificate);
        }
    }

    fn is_full(&self) -> bool {
        self.certificates.len() >= MAX_CERTIFICATES
    }
}

/// The distinct signing certificates of the APK at `path`, or why none could
/// be read (`apk_too_large`, `apk_invalid`, `apk_unsigned`).
pub fn signing_certificates(path: &Path) -> Result<Vec<Certificate>, String> {
    let mut file = File::open(path).map_err(|_| "apk_unreadable")?;
    let size = file.metadata().map_err(|_| "apk_unreadable")?.len();
    if size > MAX_APK_BYTES {
        return Err("apk_too_large".into());
    }
    let directory = central_directory(&mut file, size)?;
    let mut certificates = signing_block(&mut file, directory.offset).unwrap_or_default();
    if !certificates.is_full() {
        if let Some(with_jar) =
            jar_signature(&mut file, directory.offset, directory.size, &certificates)
        {
            certificates = with_jar;
        }
    }
    if certificates.certificates.is_empty() {
        return Err("apk_unsigned".into());
    }
    Ok(certificates.certificates)
}

pub(crate) fn read_at(file: &mut File, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|_| "apk_invalid")?;
    let mut buf = vec![0; usize::try_from(len).map_err(|_| "apk_invalid")?];
    file.read_exact(&mut buf).map_err(|_| "apk_invalid")?;
    Ok(buf)
}
pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Where the list of files of a ZIP is, and how many files it is said to hold
/// (`u16::MAX` stands for that many or more).
pub(crate) struct CentralDirectory {
    pub offset: u64,
    pub size: u64,
    pub entries: u16,
}
/// The ZIP central directory, from the end of central directory record
/// (searched in the last 64 KiB, its maximum comment).
pub(crate) fn central_directory(file: &mut File, size: u64) -> Result<CentralDirectory, String> {
    let tail = size.min(65_535 + 22);
    let buf = read_at(file, size - tail, tail)?;
    let at = (0..buf.len().saturating_sub(21))
        .rev()
        .find(|&i| u32_at(&buf, i) == Some(EOCD))
        .ok_or("apk_invalid")?;
    let cd_size = u64::from(u32_at(&buf, at + 12).ok_or("apk_invalid")?);
    let cd_offset = u64::from(u32_at(&buf, at + 16).ok_or("apk_invalid")?);
    if cd_offset + cd_size > size || cd_size > MAX_CENTRAL_DIRECTORY {
        return Err("apk_invalid".into());
    }
    Ok(CentralDirectory {
        offset: cd_offset,
        size: cd_size,
        entries: u16_at(&buf, at + 10).ok_or("apk_invalid")?,
    })
}

/// Length-prefixed (u32 LE) items of `data`.
fn items(data: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let len = usize::try_from(u32_at(data, at)?).ok()?;
        let item = data.get(at + 4..(at + 4).checked_add(len)?)?;
        out.push(item);
        at += 4 + len;
        if out.len() > 64 {
            return None;
        }
    }
    Some(out)
}
fn prefixed(data: &[u8]) -> Option<&[u8]> {
    let len = usize::try_from(u32_at(data, 0)?).ok()?;
    data.get(4..4usize.checked_add(len)?)
}

/// Certificates in one v2, v3 or v3.1 block: signers → signer: signed data →
/// digests, certificates, ...
fn scheme_certificates(pair: &[u8], certificates: &mut CertificateCollector) -> Option<()> {
    for signer in items(prefixed(pair.get(4..)?)?)? {
        let signed = prefixed(signer)?;
        let digests_len = usize::try_from(u32_at(signed, 0)?).ok()?;
        let rest = signed.get(4usize.checked_add(digests_len)?..)?;
        for cert in items(prefixed(rest)?)? {
            if cert.len() <= MAX_CERTIFICATE_BYTES {
                certificates.add(cert);
            }
        }
    }
    Some(())
}

/// Certificates of the v2, v3 and v3.1 signers.
fn signing_block(file: &mut File, cd_offset: u64) -> Option<CertificateCollector> {
    if cd_offset < 32 {
        return None;
    }
    let footer = read_at(file, cd_offset - 24, 24).ok()?;
    if footer.get(8..24)? != MAGIC {
        return None;
    }
    let size = u64_at(&footer, 0)?;
    if !(24..=MAX_SIGNING_BLOCK).contains(&size) || size + 8 > cd_offset {
        return None;
    }
    // [u64 size][pairs][u64 size][magic]: the pairs sit between the sizes.
    let block = read_at(file, cd_offset - size - 8, size + 8).ok()?;
    if u64_at(&block, 0)? != size {
        return None;
    }
    let pairs = block.get(8..block.len() - 24)?;
    let mut certificates = CertificateCollector::default();
    let mut at = 0;
    while at + 12 <= pairs.len() {
        let len = usize::try_from(u64_at(pairs, at)?).ok()?;
        let pair = pairs.get(at + 8..(at + 8).checked_add(len)?)?;
        at += 8 + len;
        let id = u32_at(pair, 0)?;
        if !SCHEMES.contains(&id) {
            continue;
        }
        // A block Android's version ignores may be damaged on purpose: it
        // never hides the certificates of the others.
        scheme_certificates(pair, &mut certificates);
        if certificates.is_full() {
            break;
        }
    }
    Some(certificates)
}

/// What the v1 signature files of one APK may cost to read: how many, and
/// their compressed and inflated bytes.
#[derive(Default)]
struct JarBudget {
    entries: usize,
    compressed: u64,
    inflated: u64,
}

impl JarBudget {
    /// Admits one signature file and returns the inflated bytes still
    /// allowed, or `None` once a budget is reached.
    fn admit(&mut self, method: u16, compressed: u64, uncompressed: u64) -> Option<u64> {
        self.entries = self.entries.checked_add(1)?;
        let next = self.compressed.checked_add(compressed)?;
        let remaining = MAX_JAR_SIGNATURE_BYTES.checked_sub(self.inflated)?;
        let claimed = if method == 0 {
            compressed
        } else {
            uncompressed
        };
        if self.entries > MAX_JAR_SIGNATURE_ENTRIES
            || next > MAX_JAR_SIGNATURE_BYTES
            || claimed > remaining
        {
            return None;
        }
        self.compressed = next;
        Some(remaining)
    }

    /// Counts what one file inflated to; false when it went past the budget.
    fn inflated(&mut self, bytes: u64, remaining: u64) -> bool {
        if bytes > remaining {
            return false;
        }
        self.inflated += bytes;
        true
    }
}

/// `META-INF/*.RSA`, `.DSA` or `.EC`, directly in `META-INF`.
fn signature_file(name: &[u8]) -> bool {
    let name = String::from_utf8_lossy(name).to_ascii_uppercase();
    name.starts_with("META-INF/")
        && !name[9..].contains('/')
        && [".RSA", ".DSA", ".EC"].iter().any(|e| name.ends_with(e))
}

/// The bytes of one stored or deflated signature file, inflated within
/// `remaining`, or `None` if it cannot be read.
fn jar_entry(
    file: &mut File,
    local: u64,
    method: u16,
    compressed: u64,
    remaining: u64,
) -> Option<Vec<u8>> {
    let header = read_at(file, local, 30).ok()?;
    if u32_at(&header, 0)? != LOCAL {
        return None;
    }
    let skip = 30 + u64::from(u16_at(&header, 26)?) + u64::from(u16_at(&header, 28)?);
    let data = read_at(file, local + skip, compressed).ok()?;
    match method {
        0 => Some(data),
        _ => miniz_oxide::inflate::decompress_to_vec_with_limit(
            &data,
            usize::try_from(remaining.min(MAX_SIGNATURE_FILE)).ok()?,
        )
        .ok(),
    }
}

/// Certificates of the v1 signature: `META-INF/*.RSA`, `.DSA` or `.EC`, a
/// PKCS #7 SignedData structure, stored or deflated.
fn jar_signature(
    file: &mut File,
    cd_offset: u64,
    cd_size: u64,
    known: &CertificateCollector,
) -> Option<CertificateCollector> {
    let cd = read_at(file, cd_offset, cd_size).ok()?;
    let mut at = 0;
    let mut entries = 0usize;
    let mut budget = JarBudget::default();
    let mut local_offsets = HashSet::new();
    let mut certificates = known.clone();
    while u32_at(&cd, at) == Some(CENTRAL) && !certificates.is_full() {
        entries = entries.checked_add(1)?;
        // Past a budget, keep the certificates already read: a signer is
        // never dropped because the archive is padded with more entries.
        if entries > MAX_CENTRAL_DIRECTORY_ENTRIES {
            break;
        }
        let method = u16_at(&cd, at + 10)?;
        let compressed = u64::from(u32_at(&cd, at + 20)?);
        let uncompressed = u64::from(u32_at(&cd, at + 24)?);
        let name_len = usize::from(u16_at(&cd, at + 28)?);
        let extra_len = usize::from(u16_at(&cd, at + 30)?);
        let comment_len = usize::from(u16_at(&cd, at + 32)?);
        let local = u64::from(u32_at(&cd, at + 42)?);
        let name = cd.get(at + 46..at + 46 + name_len)?;
        at += 46 + name_len + extra_len + comment_len;
        if !signature_file(name)
            || compressed > MAX_SIGNATURE_FILE
            || uncompressed > MAX_SIGNATURE_FILE
            || !matches!(method, 0 | 8)
        {
            continue;
        }
        let Some(remaining) = budget.admit(method, compressed, uncompressed) else {
            break;
        };
        // An entry that cannot be read, or that points at data already read,
        // is skipped, never the ones before it.
        if !local_offsets.insert(local) {
            continue;
        }
        let Some(pkcs7) = jar_entry(file, local, method, compressed, remaining) else {
            continue;
        };
        if !budget.inflated(pkcs7.len() as u64, remaining) {
            break;
        }
        if let Some(parsed) = pkcs7_certificates(&pkcs7, &certificates) {
            certificates = parsed;
        }
    }
    Some(certificates)
}

/// The first `head` bytes of each file in a ZIP archive, stored or
/// deflated, with its name: enough to tell what each file is. Bounded in
/// entries and sizes; an archive that cannot be read yields nothing.
pub fn entry_heads(path: &Path, max_entries: usize, head: usize) -> Vec<(String, Vec<u8>)> {
    const MAX_ENTRY: u64 = 32 * 1024 * 1024;
    const HEAD_INPUT: u64 = 64 * 1024;
    let mut out = Vec::new();
    let Ok(mut file) = File::open(path) else {
        return out;
    };
    let Ok(size) = file.metadata().map(|m| m.len()) else {
        return out;
    };
    let Ok(directory) = central_directory(&mut file, size) else {
        return out;
    };
    let Ok(cd) = read_at(&mut file, directory.offset, directory.size) else {
        return out;
    };
    let mut at = 0;
    while u32_at(&cd, at) == Some(CENTRAL) && out.len() < max_entries {
        let (
            Some(method),
            Some(compressed),
            Some(uncompressed),
            Some(name_len),
            Some(extra_len),
            Some(comment_len),
            Some(local),
        ) = (
            u16_at(&cd, at + 10),
            u32_at(&cd, at + 20).map(u64::from),
            u32_at(&cd, at + 24).map(u64::from),
            u16_at(&cd, at + 28).map(usize::from),
            u16_at(&cd, at + 30).map(usize::from),
            u16_at(&cd, at + 32).map(usize::from),
            u32_at(&cd, at + 42).map(u64::from),
        )
        else {
            break;
        };
        let Some(name) = cd.get(at + 46..at + 46 + name_len) else {
            break;
        };
        let name = String::from_utf8_lossy(name).into_owned();
        at += 46 + name_len + extra_len + comment_len;
        if compressed > MAX_ENTRY || uncompressed > MAX_ENTRY || local >= size {
            continue;
        }
        let Some(skip) = read_at(&mut file, local, 30)
            .ok()
            .filter(|h| u32_at(h, 0) == Some(LOCAL))
            .and_then(|h| Some(30 + u64::from(u16_at(&h, 26)?) + u64::from(u16_at(&h, 28)?)))
        else {
            continue;
        };
        if local + skip + compressed > size {
            continue;
        }
        // Only the start of each file is wanted: a stored file is read up to
        // `head` bytes, a deflated one from a bounded prefix, inflated until
        // `head` bytes come out. However large or repeated the entries are,
        // each costs at most HEAD_INPUT bytes.
        let wanted = match method {
            0 => compressed.min(head as u64),
            8 => compressed.min(HEAD_INPUT),
            _ => continue,
        };
        let Ok(data) = read_at(&mut file, local + skip, wanted) else {
            continue;
        };
        let bytes = if method == 0 {
            data
        } else {
            match miniz_oxide::inflate::decompress_to_vec_with_limit(&data, head.max(1)) {
                Ok(bytes) => bytes,
                // More output than `head`, or a prefix cut mid-stream: what
                // came out is the start of the file.
                Err(e) if !e.output.is_empty() => e.output,
                Err(_) => continue,
            }
        };
        out.push((name, bytes.into_iter().take(head).collect()));
    }
    out
}

/// One DER element: tag, content, the whole element, and what follows it.
type Element<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);
fn der(b: &[u8]) -> Option<Element<'_>> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |acc, &x| (acc << 8) | usize::from(x));
        (len, 2 + n)
    };
    let end = head.checked_add(len)?;
    Some((tag, b.get(head..end)?, b.get(..end)?, b.get(end..)?))
}

/// ContentInfo { signedData, [0] SignedData { version, digestAlgorithms,
/// encapContentInfo, [0] IMPLICIT certificates, ... } }.
fn pkcs7_certificates(b: &[u8], known: &CertificateCollector) -> Option<CertificateCollector> {
    let (0x30, content_info, _, _) = der(b)? else {
        return None;
    };
    let (0x06, _, _, rest) = der(content_info)? else {
        return None;
    };
    let (0xa0, explicit, _, _) = der(rest)? else {
        return None;
    };
    let (0x30, signed, _, _) = der(explicit)? else {
        return None;
    };
    let mut rest = signed;
    for _ in 0..3 {
        rest = der(rest)?.3; // version, digestAlgorithms, encapContentInfo
    }
    let (0xa0, mut certs, _, _) = der(rest)? else {
        return None;
    };
    let mut certificates = known.clone();
    while !certs.is_empty() && !certificates.is_full() {
        let (tag, _, whole, next) = der(certs)?;
        if tag == 0x30 && whole.len() <= MAX_CERTIFICATE_BYTES {
            certificates.add(whole);
        }
        certs = next;
    }
    Some(certificates)
}

/// A certificate's SHA-1: how stalkerware indicators (Echap's among them)
/// name signing certificates. It is only compared with published values and
/// protects nothing.
fn sha1_hex(data: &[u8]) -> String {
    crate::hex(&sha1::Sha1::digest(data)) // NOSONAR: matches certificates indicators publish in SHA-1; not used for security
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha1_matches_known_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(&[b'a'; 1000]),
            "291e9a6c66994949b57ba5e650361e98fc36b1ba"
        );
    }

    /// A ZIP with one stored entry, optionally preceded by an APK Signing
    /// Block holding `block_certs` in a v2 signer.
    fn apk(entry: (&str, &[u8]), block_certs: &[&[u8]]) -> Vec<u8> {
        let (name, data) = entry;
        let mut out = Vec::new();
        out.extend_from_slice(&LOCAL.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&[0; 4]); // crc (not checked)
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        if !block_certs.is_empty() {
            let lp = |b: &[u8]| [&(b.len() as u32).to_le_bytes()[..], b].concat();
            let certs: Vec<u8> = block_certs.iter().flat_map(|c| lp(c)).collect();
            let signed = [lp(&[]), lp(&certs), lp(&[])].concat();
            let signer = [lp(&signed), lp(&[]), lp(&[])].concat();
            let value = lp(&lp(&signer));
            let pair = [&0x7109_871au32.to_le_bytes()[..], &value].concat();
            // Followed by a damaged v3.1 block, which Android 12 ignores.
            let damaged = [&0x1b93_ad61u32.to_le_bytes()[..], &[0xff; 4]].concat();
            let pairs = [
                &(pair.len() as u64).to_le_bytes()[..],
                &pair,
                &(damaged.len() as u64).to_le_bytes(),
                &damaged,
            ]
            .concat();
            let size = (pairs.len() + 24) as u64;
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&pairs);
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(MAGIC);
        }
        let cd_offset = out.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&CENTRAL.to_le_bytes());
        cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 12]);
        cd.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        cd.extend_from_slice(name.as_bytes());
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&EOCD.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
    fn write(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f
    }
    /// A minimal DER "certificate": SEQUENCE { INTEGER n }.
    fn cert(n: u8) -> Vec<u8> {
        vec![0x30, 3, 0x02, 1, n]
    }
    /// PKCS #7 SignedData holding `certs`, as in META-INF/CERT.RSA.
    fn pkcs7(certs: &[Vec<u8>]) -> Vec<u8> {
        let tlv = |tag: u8, content: &[u8]| {
            let mut v = vec![tag];
            if content.len() < 0x80 {
                v.push(content.len() as u8);
            } else {
                v.extend_from_slice(&[0x82, (content.len() >> 8) as u8, content.len() as u8]);
            }
            v.extend_from_slice(content);
            v
        };
        let signed = [
            tlv(0x02, &[1]),
            tlv(0x31, &[]),
            tlv(0x30, &tlv(0x06, &[1, 2])),
            tlv(0xa0, &certs.concat()),
            tlv(0x31, &[]),
        ]
        .concat();
        let oid = tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]);
        tlv(0x30, &[oid, tlv(0xa0, &tlv(0x30, &signed))].concat())
    }

    #[test]
    fn reads_v2_signer_certificates_and_v1_jar_certificates() {
        let v2 = write(&apk(("classes.dex", b"dex"), &[&cert(1), &cert(2)]));
        let certs = signing_certificates(v2.path()).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].sha256, crate::hex(&Sha256::digest(cert(1))));
        assert_eq!(certs[0].sha1, sha1_hex(&cert(1)));
        let v1 = write(&apk(("META-INF/CERT.RSA", &pkcs7(&[cert(3)])), &[]));
        let certs = signing_certificates(v1.path()).unwrap();
        assert_eq!(
            certs,
            vec![Certificate {
                sha256: crate::hex(&Sha256::digest(cert(3))),
                sha1: sha1_hex(&cert(3)),
            }]
        );
        // Both schemes in one APK: each distinct certificate once.
        let both = write(&apk(
            ("META-INF/CERT.RSA", &pkcs7(&[cert(4)])),
            &[&cert(4), &cert(5)],
        ));
        assert_eq!(signing_certificates(both.path()).unwrap().len(), 2);
    }

    #[test]
    fn hostile_or_unsigned_files_yield_errors_never_panics() {
        let unsigned = write(&apk(("classes.dex", b"dex"), &[]));
        assert_eq!(
            signing_certificates(unsigned.path()).unwrap_err(),
            "apk_unsigned"
        );
        assert_eq!(
            signing_certificates(write(b"").path()).unwrap_err(),
            "apk_invalid"
        );
        let good = apk(("META-INF/CERT.RSA", &pkcs7(&[cert(3)])), &[&cert(1)]);
        // Every truncation and every single-byte corruption of a valid APK.
        for len in 0..good.len() {
            let _ = signing_certificates(write(&good[..len]).path());
        }
        for at in 0..good.len() {
            for value in [0x00, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = signing_certificates(write(&bad).path());
            }
        }
    }

    /// A ZIP archive of one entry, stored (0) or deflated (8), whose central
    /// directory lists that entry `copies` times.
    fn one_entry_zip(name: &str, data: &[u8], method: u16, copies: usize) -> Vec<u8> {
        let body = if method == 8 {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        } else {
            data.to_vec()
        };
        let mut out = Vec::new();
        out.extend_from_slice(&LOCAL.to_le_bytes());
        out.extend_from_slice(&[20, 0, 0, 0]);
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&body);
        let cd = out.len() as u32;
        for _ in 0..copies {
            out.extend_from_slice(&CENTRAL.to_le_bytes());
            out.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&[0; 12]);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        let size = out.len() as u32 - cd;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(copies as u16).to_le_bytes());
        out.extend_from_slice(&(copies as u16).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn entry_heads_read_only_the_start_of_each_file() {
        // 16 MB of zeros after a WebP header compress to a few kilobytes; the
        // central directory lists the entry 200 times. Only the first bytes
        // of each are inflated.
        let mut webp = b"RIFF\x10\x00\x00\x00WEBPVP8L".to_vec();
        webp.resize(16 * 1024 * 1024, 0);
        for method in [0u16, 8] {
            let zip = write(&one_entry_zip("strip@2x.png", &webp, method, 200));
            let started = std::time::Instant::now();
            let heads = entry_heads(zip.path(), 200, 12);
            assert_eq!(heads.len(), 200, "method {method}");
            assert!(heads
                .iter()
                .all(|(name, head)| name == "strip@2x.png" && head.as_slice() == &webp[..12]));
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "method {method}"
            );
        }
    }
}
