use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::ops::ControlFlow;
#[cfg(feature = "std")]
use std::fs::File;
#[cfg(feature = "std")]
use std::io::{self, ErrorKind};

use zeroize::Zeroize;

use crate::base64;

/// Items that can be decoded from PEM data.
pub trait PemObject: Sized {
    /// Decode the first section of this type from PEM contained in
    /// a byte slice.
    ///
    /// [`Error::NoItemsFound`] is returned if no such items are found.
    fn from_pem_slice(pem: &[u8]) -> Result<Self, Error> {
        Self::pem_slice_iter(pem)
            .next()
            .unwrap_or(Err(Error::NoItemsFound))
    }

    /// Iterate over all sections of this type from PEM contained in
    /// a byte slice.
    fn pem_slice_iter(pem: &[u8]) -> SliceIter<'_, Self> {
        SliceIter::new(pem)
    }

    /// Decode the first section of this type from the PEM contents of the named file.
    ///
    /// [`Error::NoItemsFound`] is returned if no such items are found.
    #[cfg(feature = "std")]
    fn from_pem_file(file_name: impl AsRef<std::path::Path>) -> Result<Self, Error> {
        Self::pem_file_iter(file_name)?
            .next()
            .unwrap_or(Err(Error::NoItemsFound))
    }

    /// Iterate over all sections of this type from the PEM contents of the named file.
    ///
    /// This reports errors in two phases:
    ///
    /// - errors opening the file are reported from this function directly,
    /// - errors reading from the file are reported from the returned iterator,
    #[cfg(feature = "std")]
    fn pem_file_iter(
        file_name: impl AsRef<std::path::Path>,
    ) -> Result<ReadIter<io::BufReader<File>, Self>, Error> {
        Ok(ReadIter::new(io::BufReader::new(
            File::open(file_name).map_err(Error::Io)?,
        )))
    }

    /// Decode the first section of this type from PEM read from an [`io::Read`].
    #[cfg(feature = "std")]
    fn from_pem_reader(rd: impl io::Read) -> Result<Self, Error> {
        Self::pem_reader_iter(rd)
            .next()
            .unwrap_or(Err(Error::NoItemsFound))
    }

    /// Iterate over all sections of this type from PEM present in an [`io::Read`].
    #[cfg(feature = "std")]
    fn pem_reader_iter<R: io::Read>(rd: R) -> ReadIter<io::BufReader<R>, Self> {
        ReadIter::new(io::BufReader::new(rd))
    }

    /// Conversion from a PEM [`SectionKind`] and body data.
    ///
    /// This inspects `kind`, and if it matches this type's PEM section kind,
    /// converts `der` into this type.
    fn from_pem(kind: SectionKind, der: Vec<u8>) -> Option<Self>;
}

pub(crate) trait PemObjectFilter: PemObject + From<Vec<u8>> {
    const KIND: SectionKind;
}

impl<T: PemObjectFilter + From<Vec<u8>>> PemObject for T {
    fn from_pem(kind: SectionKind, mut der: Vec<u8>) -> Option<Self> {
        match Self::KIND == kind {
            true => Some(Self::from(der)),
            false => {
                if kind.secret() {
                    der.zeroize();
                }
                None
            }
        }
    }
}

/// Extract and return all PEM sections by reading `rd`.
#[cfg(feature = "std")]
pub struct ReadIter<R, T> {
    rd: R,
    _ty: PhantomData<T>,
    line: Buffer,
    b64_buf: Buffer,
    /// Used to fuse the iterator on I/O errors
    done: bool,
}

#[cfg(feature = "std")]
impl<R: io::BufRead, T: PemObject> ReadIter<R, T> {
    /// Create a new iterator.
    pub fn new(rd: R) -> Self {
        Self {
            rd,
            _ty: PhantomData,
            line: Buffer::with_capacity(80),
            b64_buf: Buffer::with_capacity(1024),
            done: false,
        }
    }
}

#[cfg(feature = "std")]
impl<R: io::BufRead, T: PemObject> Iterator for ReadIter<R, T> {
    type Item = Result<T, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        loop {
            self.b64_buf.clear();
            return match from_buf_inner(&mut self.rd, &mut self.line, &mut self.b64_buf) {
                Ok(Some((sec, item))) => match T::from_pem(sec, item) {
                    Some(res) => Some(Ok(res)),
                    None => continue,
                },
                Ok(None) => return None,
                Err(Error::Io(error)) => {
                    self.done = true;
                    Some(Err(Error::Io(error)))
                }
                Err(err) => Some(Err(err)),
            };
        }
    }
}

/// Iterator over all PEM sections in a `&[u8]` slice.
pub struct SliceIter<'a, T> {
    current: &'a [u8],
    _ty: PhantomData<T>,
    b64_buf: Buffer,
}

impl<'a, T: PemObject> SliceIter<'a, T> {
    /// Create a new iterator.
    pub fn new(current: &'a [u8]) -> Self {
        Self {
            current,
            _ty: PhantomData,
            b64_buf: Buffer::with_capacity(1024),
        }
    }

    /// Extract and decode the next supported PEM section from `input`
    ///
    /// - `Ok(None)` is returned if there is no PEM section to read from `input`
    /// - Syntax errors and decoding errors produce a `Err(...)`
    /// - Otherwise each decoded section is returned with a `Ok(Some((..., remainder)))` where
    ///   `remainder` is the part of the `input` that follows the returned section
    fn read_section(&mut self) -> Result<Option<(SectionKind, Vec<u8>)>, Error> {
        self.b64_buf.clear();
        let mut section = None;
        loop {
            let next_line = if let Some(index) = self
                .current
                .iter()
                .position(|byte| *byte == b'\n' || *byte == b'\r')
            {
                let (line, newline_plus_remainder) = self.current.split_at(index);
                self.current = &newline_plus_remainder[1..];
                Some(line)
            } else if !self.current.is_empty() {
                let next_line = self.current;
                self.current = &[];
                Some(next_line)
            } else {
                None
            };

            match read(next_line, &mut section, &mut self.b64_buf)? {
                ControlFlow::Continue(()) => continue,
                ControlFlow::Break(item) => return Ok(item),
            }
        }
    }

    /// Returns the rest of the unparsed data.
    ///
    /// This is the slice immediately following the most
    /// recently returned item from `next()`.
    #[doc(hidden)]
    pub fn remainder(&self) -> &'a [u8] {
        self.current
    }
}

impl<T: PemObject> Iterator for SliceIter<'_, T> {
    type Item = Result<T, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            return match self.read_section() {
                Ok(Some((sec, item))) => match T::from_pem(sec, item) {
                    Some(res) => Some(Ok(res)),
                    None => continue,
                },
                Ok(None) => return None,
                Err(err) => Some(Err(err)),
            };
        }
    }
}

impl PemObject for (SectionKind, Vec<u8>) {
    fn from_pem(kind: SectionKind, der: Vec<u8>) -> Option<Self> {
        Some((kind, der))
    }
}

/// Extract and decode the next supported PEM section from `rd`.
///
/// - Ok(None) is returned if there is no PEM section read from `rd`.
/// - Underlying IO errors produce a `Err(...)`
/// - Otherwise each decoded section is returned with a `Ok(Some(...))`
#[cfg(feature = "std")]
pub fn from_buf(rd: &mut dyn io::BufRead) -> Result<Option<(SectionKind, Vec<u8>)>, Error> {
    let mut b64buf = Buffer::with_capacity(1024);
    let mut line = Buffer::with_capacity(80);
    from_buf_inner(rd, &mut line, &mut b64buf)
}

#[cfg(feature = "std")]
fn from_buf_inner(
    rd: &mut dyn io::BufRead,
    line: &mut Buffer,
    b64buf: &mut Buffer,
) -> Result<Option<(SectionKind, Vec<u8>)>, Error> {
    let mut section: Option<SectionLabel> = None;
    loop {
        line.clear();
        if matches!(&section, Some(label) if label.is_secret()) {
            line.secret = true;
        }
        let len = match read_until_newline(rd, line) {
            Ok(len) => len,
            Err(err) => {
                line.clear();
                b64buf.clear();
                return Err(Error::Io(err));
            }
        };

        let next_line = if len == 0 {
            None
        } else {
            Some(line.as_slice())
        };

        match read(next_line, &mut section, b64buf) {
            Ok(ControlFlow::Break(opt)) => {
                line.clear();
                return Ok(opt);
            }
            Ok(ControlFlow::Continue(())) => continue,
            Err(e) => {
                line.clear();
                return Err(e);
            }
        }
    }
}

#[allow(clippy::type_complexity)]
fn read(
    next_line: Option<&[u8]>,
    section: &mut Option<SectionLabel>,
    b64buf: &mut Buffer,
) -> Result<ControlFlow<Option<(SectionKind, Vec<u8>)>, ()>, Error> {
    let line = if let Some(line) = next_line {
        line
    } else {
        // EOF
        b64buf.clear();
        return match section.take() {
            Some(label) => Err(Error::MissingSectionEnd {
                end_marker: label.as_ref().to_vec(),
            }),
            None => Ok(ControlFlow::Break(None)),
        };
    };

    if line.starts_with(b"-----BEGIN ") {
        let (mut trailer, mut pos) = (0, line.len());
        for (i, &b) in line.iter().enumerate().rev() {
            match b {
                b'-' => {
                    trailer += 1;
                    pos = i;
                }
                b'\n' | b'\r' | b' ' => continue,
                _ => break,
            }
        }

        if trailer != 5 {
            b64buf.clear();
            return Err(Error::IllegalSectionStart {
                line: line.to_vec(),
            });
        }

        let ty = &line[11..pos];
        b64buf.clear();
        *section = Some(SectionLabel::from(ty));
        return Ok(ControlFlow::Continue(()));
    }

    if let Some(label) = section.as_ref() {
        if label.is_end(line) {
            let kind = match label {
                SectionLabel::Known(kind) => *kind,
                // unhandled section: have caller try again
                SectionLabel::Unknown(_) => {
                    *section = None;
                    b64buf.clear();
                    return Ok(ControlFlow::Continue(()));
                }
            };

            let mut der = vec![0u8; base64::decoded_length(b64buf.len())];
            let decoded = match kind.secret() {
                true => base64::decode_secret(b64buf.as_slice(), &mut der),
                false => base64::decode_public(b64buf.as_slice(), &mut der),
            };
            b64buf.clear();

            return match decoded {
                Ok(decoded) => {
                    let der_len = decoded.len();
                    der.truncate(der_len);
                    Ok(ControlFlow::Break(Some((kind, der))))
                }
                Err(err) => {
                    if kind.secret() {
                        der.zeroize();
                    }
                    Err(Error::Base64Decode(format!("{err:?}")))
                }
            };
        }
    }

    if let Some(label) = section.as_ref() {
        if b64buf.len().saturating_add(line.len()) > MAX_PEM_SECTION_SIZE {
            b64buf.clear();
            return Err(Error::SectionTooLarge);
        }
        if label.is_secret() {
            b64buf.secret = true;
        }
        b64buf.extend_from_slice(line);
    }

    Ok(ControlFlow::Continue(()))
}

/// Byte buffer that zeroizes secret data on clear, growth, or drop.
///
/// When `secret` is set, written bytes are zeroized before the buffer
/// is cleared, reallocated, or dropped.
struct Buffer {
    buf: Vec<u8>,
    secret: bool,
}

impl Buffer {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
            secret: false,
        }
    }

    fn extend_from_slice(&mut self, data: &[u8]) {
        if !self.secret {
            self.buf.extend_from_slice(data);
            return;
        }

        if data.len() > self.buf.capacity() - self.buf.len() {
            let required = self.buf.len().saturating_add(data.len());
            let new_cap = required.max(self.buf.capacity().saturating_mul(2));
            let mut next = Vec::with_capacity(new_cap);
            for &byte in &self.buf {
                next.push(byte);
            }
            for &byte in data {
                next.push(byte);
            }
            self.buf.as_mut_slice().zeroize();
            self.buf = next;
            return;
        }

        // `Vec::push` is guaranteed not to reallocate when capacity is sufficient,
        // whereas bulk `extend_from_slice` does not carry that guarantee.
        for &byte in data {
            self.buf.push(byte);
        }
    }

    fn clear(&mut self) {
        if self.secret {
            // Only written bytes (0..len) can hold secrets because `buf` is
            // never truncated without clearing here. Zeroing only `0..len`
            // keeps work linear even after a large public section (e.g. a CRL).
            self.buf.as_mut_slice().zeroize();
            self.secret = false;
        }
        self.buf.clear();
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn len(&self) -> usize {
        self.buf.len()
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        self.clear();
    }
}

// We've seen CRLs of 100MB (DER) / ~135MB (PEM) in the wild.
// 256MB seems like an OK upper bound.
const MAX_PEM_SECTION_SIZE: usize = 256 * 1024 * 1024;

enum SectionLabel {
    Known(SectionKind),
    Unknown(Vec<u8>),
}

impl SectionLabel {
    fn is_end(&self, line: &[u8]) -> bool {
        let rest = match line.strip_prefix(b"-----END ") {
            Some(rest) => rest,
            None => return false,
        };

        let ty = match self {
            Self::Known(kind) => kind.as_slice(),
            Self::Unknown(ty) => ty,
        };

        let rest = match rest.strip_prefix(ty) {
            Some(rest) => rest,
            None => return false,
        };

        rest.starts_with(b"-----")
    }

    fn is_secret(&self) -> bool {
        match self {
            Self::Known(kind) => kind.secret(),
            Self::Unknown(_) => false,
        }
    }
}

impl From<&[u8]> for SectionLabel {
    fn from(value: &[u8]) -> Self {
        match SectionKind::try_from(value) {
            Ok(kind) => Self::Known(kind),
            Err(_) => Self::Unknown(value.to_vec()),
        }
    }
}

impl AsRef<[u8]> for SectionLabel {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Known(kind) => kind.as_slice(),
            Self::Unknown(ty) => ty,
        }
    }
}

/// A single recognised section in a PEM file.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SectionKind {
    /// A DER-encoded x509 certificate.
    ///
    /// Appears as "CERTIFICATE" in PEM files.
    Certificate,

    /// A DER-encoded Subject Public Key Info; as specified in RFC 7468.
    ///
    /// Appears as "PUBLIC KEY" in PEM files.
    PublicKey,

    /// A DER-encoded plaintext RSA private key; as specified in PKCS #1/RFC 3447
    ///
    /// Appears as "RSA PRIVATE KEY" in PEM files.
    RsaPrivateKey,

    /// A DER-encoded plaintext private key; as specified in PKCS #8/RFC 5958
    ///
    /// Appears as "PRIVATE KEY" in PEM files.
    PrivateKey,

    /// A Sec1-encoded plaintext private key; as specified in RFC 5915
    ///
    /// Appears as "EC PRIVATE KEY" in PEM files.
    EcPrivateKey,

    /// A Certificate Revocation List; as specified in RFC 5280
    ///
    /// Appears as "X509 CRL" in PEM files.
    Crl,

    /// A Certificate Signing Request; as specified in RFC 2986
    ///
    /// Appears as "CERTIFICATE REQUEST" in PEM files.
    Csr,

    /// An EchConfigList structure, as specified in
    /// <https://www.ietf.org/archive/id/draft-farrell-tls-pemesni-05.html>.
    ///
    /// Appears as "ECHCONFIG" in PEM files.
    EchConfigList,
}

impl SectionKind {
    const fn secret(&self) -> bool {
        match self {
            Self::RsaPrivateKey | Self::PrivateKey | Self::EcPrivateKey => true,
            Self::Certificate | Self::PublicKey | Self::Crl | Self::Csr | Self::EchConfigList => {
                false
            }
        }
    }

    fn as_slice(&self) -> &'static [u8] {
        match self {
            Self::Certificate => b"CERTIFICATE",
            Self::PublicKey => b"PUBLIC KEY",
            Self::RsaPrivateKey => b"RSA PRIVATE KEY",
            Self::PrivateKey => b"PRIVATE KEY",
            Self::EcPrivateKey => b"EC PRIVATE KEY",
            Self::Crl => b"X509 CRL",
            Self::Csr => b"CERTIFICATE REQUEST",
            Self::EchConfigList => b"ECHCONFIG",
        }
    }
}

impl TryFrom<&[u8]> for SectionKind {
    type Error = ();

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Ok(match value {
            b"CERTIFICATE" => Self::Certificate,
            b"PUBLIC KEY" => Self::PublicKey,
            b"RSA PRIVATE KEY" => Self::RsaPrivateKey,
            b"PRIVATE KEY" => Self::PrivateKey,
            b"EC PRIVATE KEY" => Self::EcPrivateKey,
            b"X509 CRL" => Self::Crl,
            b"CERTIFICATE REQUEST" => Self::Csr,
            b"ECHCONFIG" => Self::EchConfigList,
            _ => return Err(()),
        })
    }
}

/// Errors that may arise when parsing the contents of a PEM file
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// a section is missing its "END marker" line
    MissingSectionEnd {
        /// the expected "END marker" line that was not found
        end_marker: Vec<u8>,
    },

    /// syntax error found in the line that starts a new section
    IllegalSectionStart {
        /// line that contains the syntax error
        line: Vec<u8>,
    },

    /// base64 decode error
    Base64Decode(String),

    /// I/O errors, from APIs that accept `std::io` types.
    #[cfg(feature = "std")]
    Io(io::Error),

    /// No items found of desired type
    NoItemsFound,

    /// PEM section exceeds maximum allowed size of 256 MB
    SectionTooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSectionEnd { end_marker } => {
                write!(f, "missing section end marker: {end_marker:?}")
            }
            Self::IllegalSectionStart { line } => {
                write!(f, "illegal section start: {line:?}")
            }
            Self::Base64Decode(e) => write!(f, "base64 decode error: {e}"),
            #[cfg(feature = "std")]
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::NoItemsFound => write!(f, "no items found"),
            Self::SectionTooLarge => {
                write!(f, "PEM section exceeds maximum allowed size of 256 MB")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

// Ported from https://github.com/rust-lang/rust/blob/91cfcb021935853caa06698b759c293c09d1e96a/library/std/src/io/mod.rs#L1990 and
// modified to look for our accepted newlines.
#[cfg(feature = "std")]
fn read_until_newline<R: io::BufRead + ?Sized>(r: &mut R, buf: &mut Buffer) -> io::Result<usize> {
    let mut read = 0;
    loop {
        let (done, used) = {
            let available = match r.fill_buf() {
                Ok(n) => n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            match available
                .iter()
                .copied()
                .position(|b| b == b'\n' || b == b'\r')
            {
                Some(i) => {
                    buf.extend_from_slice(&available[..=i]);
                    (true, i + 1)
                }
                None => {
                    buf.extend_from_slice(available);
                    (false, available.len())
                }
            }
        };
        r.consume(used);
        read += used;
        if done || used == 0 {
            return Ok(read);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use crate::PrivatePkcs8KeyDer;
    use crate::{CertificateDer, PrivateKeyDer};

    #[test]
    fn buffer_secret_growth_and_clear() {
        let mut buf = Buffer::with_capacity(16);
        buf.secret = true;
        buf.extend_from_slice(b"0123456789abcdef");
        assert_eq!(buf.as_slice(), b"0123456789abcdef");

        buf.extend_from_slice(b"ghijklmnop");
        assert_eq!(buf.as_slice(), b"0123456789abcdefghijklmnop");
        assert!(buf.secret);
        assert!(buf.buf.capacity() >= 32);

        buf.clear();
        assert!(!buf.secret);
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn slice_iter_clears_private_key_buffers() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let pem = large_pem(label, false);
            let mut iter = SliceIter::<PrivateKeyDer<'static>>::new(&pem);
            let mut key = iter.next().unwrap().unwrap();
            key.zeroize();

            assert!(!iter.b64_buf.secret);
            assert_eq!(iter.b64_buf.len(), 0);
            assert!(iter.b64_buf.buf.capacity() >= 3264);
            assert!(iter.next().is_none());
        }

        let cert_pem = large_pem("CERTIFICATE", false);
        let mut iter = SliceIter::<CertificateDer<'static>>::new(&cert_pem);
        assert!(iter.next().unwrap().is_ok());
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);
    }

    #[test]
    fn slice_iter_clears_buffers_on_errors_and_interrupted_section() {
        // Corrupt base64 near the end.
        let mut bad_b64 = large_pem("PRIVATE KEY", false);
        let end_pos = find_end(&bad_b64);
        bad_b64.splice(end_pos..end_pos, b"%%%%\n".iter().copied());
        let mut iter = SliceIter::<PrivateKeyDer<'static>>::new(&bad_b64);
        assert!(matches!(iter.next(), Some(Err(Error::Base64Decode(_)))));
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);

        // Missing END marker (truncated at EOF).
        let mut truncated = large_pem("PRIVATE KEY", false);
        truncated.truncate(find_end(&truncated));
        let mut iter = SliceIter::<PrivateKeyDer<'static>>::new(&truncated);
        assert!(matches!(
            iter.next(),
            Some(Err(Error::MissingSectionEnd { .. }))
        ));
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);

        // Illegal BEGIN header inside an unclosed private key.
        let mut illegal = large_pem("PRIVATE KEY", false);
        illegal.truncate(find_end(&illegal));
        illegal.extend_from_slice(b"-----BEGIN BROKEN\n");
        let mut iter = SliceIter::<PrivateKeyDer<'static>>::new(&illegal);
        assert!(matches!(
            iter.next(),
            Some(Err(Error::IllegalSectionStart { .. }))
        ));
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);

        // New BEGIN CERTIFICATE interrupts an unclosed PRIVATE KEY.
        let mut interrupted = large_pem("PRIVATE KEY", false);
        interrupted.truncate(find_end(&interrupted));
        interrupted
            .extend_from_slice(b"-----BEGIN CERTIFICATE-----\naGk=\n-----END CERTIFICATE-----\n");
        let mut iter = SliceIter::<CertificateDer<'static>>::new(&interrupted);
        let cert = iter.next().unwrap().unwrap();
        assert_eq!(cert.as_ref(), b"hi");
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn from_buf_and_read_iter_clear_line_and_b64_buffers() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let pem = large_pem(label, false);
            let mut cursor = io::Cursor::new(pem.as_slice());
            let mut line = Buffer::with_capacity(80);
            let mut b64buf = Buffer::with_capacity(1024);

            let (_, mut der) = from_buf_inner(&mut cursor, &mut line, &mut b64buf)
                .unwrap()
                .unwrap();
            der.zeroize();

            assert!(!line.secret);
            assert_eq!(line.len(), 0);
            assert!(!b64buf.secret);
            assert_eq!(b64buf.len(), 0);
            assert!(b64buf.buf.capacity() >= 3264);
        }

        // Single unwrapped line forces `line` to grow while marked secret.
        let pem = large_pem("PRIVATE KEY", true);
        let mut cursor = io::Cursor::new(pem.as_slice());
        let mut line = Buffer::with_capacity(80);
        let mut b64buf = Buffer::with_capacity(1024);
        let (_, mut der) = from_buf_inner(&mut cursor, &mut line, &mut b64buf)
            .unwrap()
            .unwrap();
        der.zeroize();
        assert!(!line.secret);
        assert_eq!(line.len(), 0);
        assert!(line.buf.capacity() >= 3264);
        assert!(!b64buf.secret);
        assert_eq!(b64buf.len(), 0);

        // ReadIter exercises the same buffers across iterator state.
        let mut iter =
            ReadIter::<_, PrivatePkcs8KeyDer<'static>>::new(io::Cursor::new(pem.as_slice()));
        let mut key = iter.next().unwrap().unwrap();
        key.zeroize();
        assert!(!iter.line.secret);
        assert_eq!(iter.line.len(), 0);
        assert!(!iter.b64_buf.secret);
        assert_eq!(iter.b64_buf.len(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn from_buf_clears_buffers_on_io_error_mid_section() {
        // Multi-line private key cut mid-line so both `b64buf` (previous lines)
        // and `line` (partial current line) hold secret data when the I/O error hits.
        let pem = large_pem("PRIVATE KEY", false);
        let cut = pem.len() / 2;
        let mut reader = FailAfterBufReader {
            data: &pem[..cut],
            pos: 0,
            chunk: 16,
        };
        let mut line = Buffer::with_capacity(80);
        let mut b64buf = Buffer::with_capacity(1024);

        let res = from_buf_inner(&mut reader, &mut line, &mut b64buf);
        assert!(matches!(res, Err(Error::Io(_))));
        assert!(!line.secret);
        assert_eq!(line.len(), 0);
        assert!(!b64buf.secret);
        assert_eq!(b64buf.len(), 0);
    }

    fn large_pem(label: &str, single_line: bool) -> Vec<u8> {
        let b64 = vec![b'A'; 3264];
        let mut pem = Vec::with_capacity(b64.len() + 128);
        pem.extend_from_slice(b"-----BEGIN ");
        pem.extend_from_slice(label.as_bytes());
        pem.extend_from_slice(b"-----\n");
        if single_line {
            pem.extend_from_slice(&b64);
            pem.push(b'\n');
        } else {
            for chunk in b64.chunks(64) {
                pem.extend_from_slice(chunk);
                pem.push(b'\n');
            }
        }
        pem.extend_from_slice(b"-----END ");
        pem.extend_from_slice(label.as_bytes());
        pem.extend_from_slice(b"-----\n");
        pem
    }

    fn find_end(pem: &[u8]) -> usize {
        pem.windows(b"-----END".len())
            .position(|window| window == b"-----END")
            .unwrap()
    }

    #[cfg(feature = "std")]
    struct FailAfterBufReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk: usize,
    }

    #[cfg(feature = "std")]
    impl io::Read for FailAfterBufReader<'_> {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            unreachable!()
        }
    }

    #[cfg(feature = "std")]
    impl io::BufRead for FailAfterBufReader<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.pos >= self.data.len() {
                return Err(io::Error::other("injected error"));
            }
            let end = (self.pos + self.chunk).min(self.data.len());
            Ok(&self.data[self.pos..end])
        }

        fn consume(&mut self, amt: usize) {
            self.pos += amt;
        }
    }
}
