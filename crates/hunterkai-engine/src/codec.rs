//! The encoding of worker messages.
//!
//! Every message is compact JSON (no whitespace): misuse findings and ledger statuses use
//! internally tagged enums, which only a self-describing format can carry, and the messages are
//! small. The one large thing a worker sends is the lowered module of a file. It travels in the
//! IR's own binary form ([`hunterkai_ir::binary`]) behind the JSON of its [`FileReport`], which
//! keeps frames small and lets the engine read a module at a fraction of the cost of JSON.

use std::io;

use hunterkai_ir::binary;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::files::FileReport;

fn invalid(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Encode a message.
pub fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(invalid)
}

/// Decode a message.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(invalid)
}

/// Encode a file's report: the length of its JSON (4 bytes, little-endian), the JSON without the
/// module, then the module in its binary form, or nothing for a file without one.
pub fn encode_report(mut report: FileReport) -> io::Result<Vec<u8>> {
    let module = report.module.take();
    let json = encode(&report)?;
    drop(report);
    let module = module.map(|m| binary::encode(&m)).unwrap_or_default();
    let len = u32::try_from(json.len()).map_err(invalid)?;
    let mut out = Vec::with_capacity(size_of::<u32>() + json.len() + module.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(&module);
    Ok(out)
}

/// Decode a file's report. The bytes may be anything.
pub fn decode_report(bytes: &[u8]) -> io::Result<FileReport> {
    let (len, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("a report without its length"))?;
    let (json, module) = usize::try_from(u32::from_le_bytes(*len))
        .ok()
        .and_then(|len| rest.split_at_checked(len))
        .ok_or_else(|| invalid("a report shorter than it says"))?;
    // The lists of a JSON message grow while it is read, and keep the room they grew into. A scan
    // keeps every report until its flow analysis ends, so it keeps a copy, which holds each list
    // at its exact length. The module below is read that way in the first place.
    let grown: FileReport = decode(json)?;
    let mut report = grown.clone();
    drop(grown);
    if report.module.is_some() {
        return Err(invalid("a report with its module in the wrong place"));
    }
    if !module.is_empty() {
        report.module = Some(binary::decode(module).map_err(invalid)?);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hunterkai_core::ledger::FileStatus;
    use hunterkai_ir::{Function, Module};

    fn report(module: Option<Module>) -> FileReport {
        FileReport {
            module,
            ..FileReport::status_only(7, FileStatus::Analysed)
        }
    }

    fn module() -> Module {
        Module {
            path: "app/views.py".into(),
            module_name: "app.views".into(),
            functions: vec![Function::default()],
            ..Module::default()
        }
    }

    #[test]
    fn reports_round_trip_with_and_without_a_module() {
        for r in [report(None), report(Some(module()))] {
            let bytes = encode_report(r.clone()).unwrap();
            assert_eq!(decode_report(&bytes).unwrap(), r);
        }
    }

    #[test]
    fn a_decoded_report_has_no_spare_room() {
        let mut sent = report(Some(module()));
        sent.project_uses = Some(vec!["rule".into(); 5]);
        let read = decode_report(&encode_report(sent).unwrap()).unwrap();
        let uses = read.project_uses.unwrap();
        assert_eq!((uses.len(), uses.capacity()), (5, 5));
        let functions = read.module.unwrap().functions;
        assert_eq!(functions.capacity(), functions.len());
    }

    #[test]
    fn a_broken_report_is_an_error() {
        let bytes = encode_report(report(Some(module()))).unwrap();
        let json_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        for cut in 0..bytes.len() {
            // Cut right behind the JSON it reads as the report of a file without a module.
            assert_eq!(decode_report(&bytes[..cut]).is_ok(), cut == 4 + json_len);
        }
        let mut more = bytes.clone();
        more.push(0);
        assert!(decode_report(&more).is_err());
        let mut long = bytes;
        long[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_report(&long).is_err());
        // A module inside the JSON is not read: it has one place.
        let json = serde_json::to_vec(&report(Some(module()))).unwrap();
        let mut inside = (json.len() as u32).to_le_bytes().to_vec();
        inside.extend_from_slice(&json);
        assert!(decode_report(&inside).is_err());
    }
}
