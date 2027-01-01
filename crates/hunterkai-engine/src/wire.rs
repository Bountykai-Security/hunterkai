//! The worker protocol: what the supervisor sends a worker process and what comes back.
//!
//! Messages travel as frames on the worker's standard input and output: a 4-byte little-endian
//! length, then the message encoded by [`codec`]. A worker first loads its rules and writes one
//! [`WorkerReady`] frame. The supervisor then sends [`Batch`]es of [`FileJob`]s; the worker
//! answers each job, in order, with one [`FileReport`]. Nothing else is ever written to a worker's
//! standard output, so a crash shows up as the end of the stream before every job of a batch is
//! answered.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use hunterkai_core::FileKind;
use hunterkai_misuse::{ReportedUse, SettingAnswer, SettingQuestion};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::codec;
use crate::files::FileReport;

/// Largest frame either side writes or accepts.
pub const MAX_FRAME_BYTES: usize = 512 * 1024 * 1024;

/// Settings every job of a batch is analysed with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSettings {
    /// Syntax-tree depth limit ([`ScanConfig::max_depth`](hunterkai_core::config::ScanConfig)).
    pub max_depth: u32,
    /// How long one file may parse before the parse is stopped (a capped row).
    pub parse_limit_ms: u64,
    /// How long the queries of the code rules may take on one file before they are stopped (a
    /// capped row).
    pub query_limit_ms: u64,
    /// After this long on one file the worker ends itself, in case its supervisor is gone.
    pub watchdog_ms: u64,
    /// What the files are asked about the settings that hold findings of other files back.
    /// When there are any, a job is only that question ([`crate::setting_defaults`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub questions: Vec<SettingQuestion>,
}

/// One file to analyse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileJob {
    /// The supervisor's index of the file; echoed in the report.
    pub id: u32,
    /// Repository-relative path, forward slashes.
    pub path: String,
    /// Where to read it, in the platform's own encoding (names need not be valid Unicode).
    pub abs: NativePath,
    pub kind: FileKind,
    /// Size recorded by the universe; the read is capped at it.
    pub size: u64,
    /// Content hash recorded by the universe; the bytes read must match it.
    pub hash: Option<String>,
    /// Production code of the scan imports this file, so the misuse rules that skip test,
    /// fixture and example paths apply to it as well: such a path must not hide code the
    /// application runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imported_by_production: bool,
    /// What the other files answered to this one's questions about its settings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<SettingAnswer>,
    /// The file's own misuse findings, for a job that asks it about settings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reported: Vec<ReportedUse>,
}

/// The first frame a worker writes: its rules are loaded and it is ready for batches. Start-up
/// work therefore never counts against the time limit of the first file a worker analyses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerReady {
    /// The worker's engine version. The supervisor refuses a worker of another version.
    pub version: String,
}

impl WorkerReady {
    /// The message this engine's workers send.
    pub fn current() -> WorkerReady {
        WorkerReady {
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// A batch of jobs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub settings: JobSettings,
    pub jobs: Vec<FileJob>,
}

/// A path in the platform's own encoding, carried as hex text: raw bytes on Unix, UTF-16 code
/// units (little-endian) on Windows. File names need not be valid Unicode on either.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NativePath(String);

impl NativePath {
    /// Encode a path.
    pub fn new(path: &Path) -> NativePath {
        let bytes = native_bytes(path.as_os_str());
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        NativePath(hex)
    }

    /// Decode the path, or `None` when the text is not a valid encoding.
    pub fn to_path_buf(&self) -> Option<PathBuf> {
        let (pairs, rest) = self.0.as_bytes().as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        let mut bytes = Vec::with_capacity(pairs.len());
        for &[hi, lo] in pairs {
            bytes.push((hex_value(hi)? << 4) | hex_value(lo)?);
        }
        os_string(bytes).map(PathBuf::from)
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(unix)]
fn native_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(unix)]
fn os_string(bytes: Vec<u8>) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    Some(OsString::from_vec(bytes))
}

#[cfg(windows)]
fn native_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().flat_map(u16::to_le_bytes).collect()
}

#[cfg(windows)]
fn os_string(bytes: Vec<u8>) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt;
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let wide: Vec<u16> = pairs.iter().map(|&p| u16::from_le_bytes(p)).collect();
    Some(OsString::from_wide(&wide))
}

#[cfg(not(any(unix, windows)))]
fn native_bytes(s: &std::ffi::OsStr) -> Vec<u8> {
    s.to_string_lossy().as_bytes().to_vec()
}

#[cfg(not(any(unix, windows)))]
fn os_string(bytes: Vec<u8>) -> Option<OsString> {
    String::from_utf8(bytes).ok().map(OsString::from)
}

/// Write one message as a frame and flush.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> io::Result<()> {
    write_bytes(w, &codec::encode(value)?)
}

/// Write the report of one file as a frame and flush.
pub fn write_report<W: Write>(w: &mut W, report: FileReport) -> io::Result<()> {
    write_bytes(w, &codec::encode_report(report)?)
}

fn write_bytes<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a message of {} bytes is larger than a frame", bytes.len()),
        ));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(bytes)?;
    w.flush()
}

/// Read one frame. `Ok(None)` at a clean end of stream (between frames); an error for a stream
/// that ends inside a frame, a frame over [`MAX_FRAME_BYTES`] or a message that does not decode.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    read_bytes(r)?.map(|b| codec::decode(&b)).transpose()
}

/// Read the report of one file, as [`read_frame`] reads any other message.
pub fn read_report<R: Read>(r: &mut R) -> io::Result<Option<FileReport>> {
    read_bytes(r)?.map(|b| codec::decode_report(&b)).transpose()
}

fn read_bytes<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < len.len() {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the stream ended inside a frame header",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let n = usize::try_from(u32::from_le_bytes(len)).unwrap_or(usize::MAX);
    if n > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a frame of {n} bytes is larger than allowed"),
        ));
    }
    // Grow the buffer as bytes arrive rather than trusting the header with one allocation.
    let mut buf = Vec::with_capacity(n.min(1 << 20));
    r.take(n as u64).read_to_end(&mut buf)?;
    if buf.len() != n {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the stream ended inside a frame",
        ));
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_paths_round_trip() {
        for p in [
            "/srv/repo/a.py",
            "C:\\work\\名前\\λ.js",
            "dir with spaces/x",
        ] {
            let n = NativePath::new(Path::new(p));
            assert_eq!(n.to_path_buf().unwrap(), PathBuf::from(p));
        }
        assert!(NativePath("abc".into()).to_path_buf().is_none());
        assert!(NativePath("zz".into()).to_path_buf().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_names_survive() {
        use std::os::unix::ffi::OsStringExt;
        let raw = PathBuf::from(OsString::from_vec(vec![b'a', 0xff, b'b']));
        assert_eq!(NativePath::new(&raw).to_path_buf().unwrap(), raw);
    }

    #[test]
    fn frames_round_trip_and_reject_truncation() {
        let batch = Batch {
            settings: JobSettings {
                max_depth: 512,
                parse_limit_ms: 1000,
                query_limit_ms: 1000,
                watchdog_ms: 5000,
                questions: Vec::new(),
            },
            jobs: vec![FileJob {
                id: 7,
                path: "app/x.py".into(),
                abs: NativePath::new(Path::new("/r/app/x.py")),
                kind: FileKind::from_path("app/x.py"),
                size: 3,
                hash: None,
                imported_by_production: true,
                answers: Vec::new(),
                reported: Vec::new(),
            }],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &batch).unwrap();
        write_frame(&mut buf, &batch).unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame::<_, Batch>(&mut r).unwrap().unwrap(), batch);
        assert_eq!(read_frame::<_, Batch>(&mut r).unwrap().unwrap(), batch);
        assert!(read_frame::<_, Batch>(&mut r).unwrap().is_none());

        // The first frame whole, then three bytes of the second frame's header.
        let cut = &buf[..buf.len() / 2 + 3];
        let mut r = cut;
        assert!(read_frame::<_, Batch>(&mut r).is_ok());
        assert!(read_frame::<_, Batch>(&mut r).is_err());
        let mut r = &buf[..2];
        assert!(read_frame::<_, Batch>(&mut r).is_err());

        let mut huge = (u32::MAX).to_le_bytes().to_vec();
        huge.extend_from_slice(b"xx");
        let mut r = &huge[..];
        assert!(read_frame::<_, Batch>(&mut r).is_err());
    }
}
