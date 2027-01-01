//! The only kinds of number a report may print.
//!
//! A scan prints exact counts the engine can re-derive ([`Count`]), measurements of the current
//! run ([`Measurement`]), labelled upper bounds ([`UpperBound`]) and rates backed by a verified
//! certificate ([`CertifiedRate`]). Nothing else. Renderers format every number through these
//! types, so a percentage cannot slip into a report by accident.
//!
//! A [`CertifiedRate`] can only be built from a [`VerifiedCertificate`], and no code outside this
//! crate can build one of those: there is no certificate verifier yet ([`verify_certificate`]
//! always refuses). Every precision figure therefore prints [`UNMEASURED`].
//!
//! Positions and identifiers that happen to be numeric (line numbers, CWE ids) are not
//! quantities; they print through [`LineNo`] and [`CweId`] so that every number in a report goes
//! through a type of this module.

use std::fmt;

use serde::{Serialize, Serializer};

pub use hunterkai_core::UNMEASURED;

/// An exact count that the engine can re-derive from this scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Count(pub u64);

impl Count {
    /// A count of a collection's length.
    pub fn of_len(n: usize) -> Count {
        Count(u64::try_from(n).unwrap_or(u64::MAX))
    }

    /// `one` when the count is exactly 1, `many` otherwise.
    pub fn plural<'s>(self, one: &'s str, many: &'s str) -> &'s str {
        if self.0 == 1 { one } else { many }
    }
}

impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for Count {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}

/// The unit of a [`Measurement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unit {
    /// Wall-clock milliseconds.
    Milliseconds,
    /// Bytes of input or memory.
    Bytes,
    /// Model tokens as the provider billed them.
    Tokens,
}

/// A measurement of the current run, for example its wall time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Measurement {
    pub value: u64,
    pub unit: Unit,
}

impl Measurement {
    pub fn millis(value: u64) -> Measurement {
        Measurement {
            value,
            unit: Unit::Milliseconds,
        }
    }

    pub fn bytes(value: u64) -> Measurement {
        Measurement {
            value,
            unit: Unit::Bytes,
        }
    }

    pub fn tokens(value: u64) -> Measurement {
        Measurement {
            value,
            unit: Unit::Tokens,
        }
    }
}

impl fmt::Display for Measurement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.value;
        match self.unit {
            Unit::Milliseconds => {
                if v < 1_000 {
                    write!(f, "{v} ms")
                } else if v < 60_000 {
                    // One decimal, truncated (integer arithmetic keeps output exact and stable).
                    write!(f, "{}.{} s", v / 1_000, (v % 1_000) / 100)
                } else {
                    let secs = v / 1_000;
                    write!(f, "{} min {:02} s", secs / 60, secs % 60)
                }
            }
            Unit::Bytes => {
                const KIB: u64 = 1024;
                const MIB: u64 = KIB * 1024;
                const GIB: u64 = MIB * 1024;
                let (div, name) = if v >= GIB {
                    (GIB, "GiB")
                } else if v >= MIB {
                    (MIB, "MiB")
                } else if v >= KIB {
                    (KIB, "KiB")
                } else {
                    return write!(f, "{v} {}", if v == 1 { "byte" } else { "bytes" });
                };
                write!(f, "{}.{} {name}", v / div, (v % div) * 10 / div)
            }
            Unit::Tokens => write!(f, "{v} {}", if v == 1 { "token" } else { "tokens" }),
        }
    }
}

/// A labelled upper bound computed from this run's counts and the configured caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpperBound {
    pub value: u64,
    /// `None` for a bound on a count.
    pub unit: Option<Unit>,
}

impl UpperBound {
    pub fn count(value: u64) -> UpperBound {
        UpperBound { value, unit: None }
    }

    pub fn measurement(m: Measurement) -> UpperBound {
        UpperBound {
            value: m.value,
            unit: Some(m.unit),
        }
    }
}

impl fmt::Display for UpperBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.unit {
            None => write!(f, "at most {} (upper bound)", Count(self.value)),
            Some(unit) => write!(
                f,
                "at most {} (upper bound)",
                Measurement {
                    value: self.value,
                    unit
                }
            ),
        }
    }
}

/// A certificate that passed verification against the release key.
///
/// Fields are private and there is no public constructor: only a successful
/// [`verify_certificate`] could produce one, and there is no verifier yet.
///
/// ```compile_fail
/// // Code outside this crate cannot forge a verified certificate.
/// use hunterkai_report::numbers::VerifiedCertificate;
/// let cert = VerifiedCertificate { id: String::new(), rate_ppm: 999_000 };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCertificate {
    id: String,
    /// The certified rate in parts per million.
    rate_ppm: u32,
}

/// Why a certificate was not accepted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CertificateError {
    /// This build has no certificate verifier, so no certificate can be accepted.
    #[error("certificate verification is not available in this version")]
    VerifierUnavailable,
}

/// Verify a signed certificate. **Stub:** there is no release key and no verifier yet, so every
/// certificate is refused and every rate prints [`UNMEASURED`].
pub fn verify_certificate(_signed: &[u8]) -> Result<VerifiedCertificate, CertificateError> {
    Err(CertificateError::VerifierUnavailable)
}

/// A rate (for example a precision) backed by a verified certificate. The only way to build one
/// is [`CertifiedRate::from_certificate`]; there is no constructor from a float.
///
/// ```compile_fail
/// // No struct literal and no float constructor: a rate needs a verified certificate.
/// use hunterkai_report::numbers::CertifiedRate;
/// let rate = CertifiedRate { rate_ppm: 950_000, certificate_id: String::new() };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedRate {
    rate_ppm: u32,
    certificate_id: String,
}

impl CertifiedRate {
    pub fn from_certificate(cert: &VerifiedCertificate) -> CertifiedRate {
        CertifiedRate {
            rate_ppm: cert.rate_ppm.min(1_000_000),
            certificate_id: cert.id.clone(),
        }
    }

    /// The id of the certificate this rate comes from.
    pub fn certificate_id(&self) -> &str {
        &self.certificate_id
    }
}

impl fmt::Display for CertifiedRate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Percent with one decimal, truncated: 1_000_000 ppm = 100.0%.
        let tenths = self.rate_ppm / 1_000;
        write!(
            f,
            "{}.{}% (certificate {})",
            tenths / 10,
            tenths % 10,
            self.certificate_id
        )
    }
}

/// What a report prints for a precision: a certified rate, or "unmeasured".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision<'a> {
    Certified(&'a CertifiedRate),
    Unmeasured,
}

impl Precision<'_> {
    /// The precision a report prints for any finding or stream: no certificate can be
    /// verified yet, so it is always [`Precision::Unmeasured`]. A record's own `precision` field
    /// is never printed, because a record cannot prove that a certificate applies.
    pub fn current() -> Precision<'static> {
        Precision::Unmeasured
    }
}

impl fmt::Display for Precision<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Precision::Certified(rate) => rate.fmt(f),
            Precision::Unmeasured => f.write_str(UNMEASURED),
        }
    }
}

impl Unit {
    /// The unit's name in machine-readable output.
    pub fn id(self) -> &'static str {
        match self {
            Unit::Milliseconds => "milliseconds",
            Unit::Bytes => "bytes",
            Unit::Tokens => "tokens",
        }
    }
}

impl Serialize for Measurement {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Measurement", 2)?;
        st.serialize_field("value", &self.value)?;
        st.serialize_field("unit", self.unit.id())?;
        st.end()
    }
}

/// A 1-based line number: a position, not a quantity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineNo(pub u32);

impl fmt::Display for LineNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for LineNo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0)
    }
}

/// A 1-based column number (characters or bytes, as the format declares): a position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ColumnNo(pub u32);

impl fmt::Display for ColumnNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for ColumnNo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0)
    }
}

/// A CWE identifier, printed as `CWE-<n>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CweId(pub u32);

impl CweId {
    /// The GitHub code-scanning tag form, `external/cwe/cwe-<n>`.
    pub fn tag(self) -> String {
        format!("external/cwe/cwe-{}", self.0)
    }
}

impl fmt::Display for CweId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CWE-{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_plurals() {
        assert_eq!(Count(0).to_string(), "0");
        assert_eq!(Count(12345).to_string(), "12345");
        assert_eq!(Count(1).plural("file", "files"), "file");
        assert_eq!(Count(2).plural("file", "files"), "files");
        assert_eq!(Count::of_len(3), Count(3));
        assert_eq!(serde_json::to_string(&Count(7)).unwrap(), "7");
    }

    #[test]
    fn measurements_print_exactly() {
        assert_eq!(Measurement::millis(850).to_string(), "850 ms");
        assert_eq!(Measurement::millis(12_345).to_string(), "12.3 s");
        assert_eq!(Measurement::millis(185_000).to_string(), "3 min 05 s");
        assert_eq!(Measurement::bytes(1).to_string(), "1 byte");
        assert_eq!(Measurement::bytes(512).to_string(), "512 bytes");
        assert_eq!(Measurement::bytes(1536).to_string(), "1.5 KiB");
        assert_eq!(Measurement::bytes(10 * 1024 * 1024).to_string(), "10.0 MiB");
        assert_eq!(
            Measurement::bytes(u64::MAX).to_string(),
            "17179869183.9 GiB"
        );
        assert_eq!(Measurement::tokens(2).to_string(), "2 tokens");
    }

    #[test]
    fn upper_bounds_are_labelled() {
        assert_eq!(
            UpperBound::count(40).to_string(),
            "at most 40 (upper bound)"
        );
        assert_eq!(
            UpperBound::measurement(Measurement::tokens(9)).to_string(),
            "at most 9 tokens (upper bound)"
        );
    }

    #[test]
    fn precision_is_unmeasured_without_a_certificate() {
        assert!(verify_certificate(b"{\"rate\": 0.99}").is_err());
        assert_eq!(Precision::current().to_string(), "unmeasured");
    }

    #[test]
    fn a_certified_rate_prints_with_its_certificate() {
        // Only code inside this crate can build a verified certificate (here, a test).
        let cert = VerifiedCertificate {
            id: "cert-1".into(),
            rate_ppm: 912_345,
        };
        let rate = CertifiedRate::from_certificate(&cert);
        assert_eq!(rate.certificate_id(), "cert-1");
        assert_eq!(
            Precision::Certified(&rate).to_string(),
            "91.2% (certificate cert-1)"
        );
    }

    #[test]
    fn machine_forms() {
        assert_eq!(
            serde_json::to_string(&Measurement::millis(5)).unwrap(),
            r#"{"value":5,"unit":"milliseconds"}"#
        );
        assert_eq!(serde_json::to_string(&LineNo(3)).unwrap(), "3");
        assert_eq!(serde_json::to_string(&ColumnNo(4)).unwrap(), "4");
    }

    #[test]
    fn identifiers() {
        assert_eq!(LineNo(42).to_string(), "42");
        assert_eq!(CweId(89).to_string(), "CWE-89");
        assert_eq!(CweId(89).tag(), "external/cwe/cwe-89");
    }
}
