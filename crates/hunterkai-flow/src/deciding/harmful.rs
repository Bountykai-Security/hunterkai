//! Values that are harmful for a class whatever else the code does with them.
//!
//! A test whose text or pattern the code spells out can be worked out: when one of these values
//! passes it, a harmful value passes, and the test says nothing about the finding. `;` excluded
//! from a shell command leaves `$(...)`, `^[\w./-]+$` matches `../../etc/passwd`, and a path
//! without `..` may still start at the root. Several tests on one way keep out what each of
//! them keeps out.

use hunterkai_core::VulnClass;

use super::Changes;
use super::origins::Part;
use super::votes::Bits;

/// Harmful values of a class, as a test of this part of the value sees them, for a value that
/// reaches the sink with these changes; no more than [`Bits`] has bits. None of a class whose
/// harmful values are no texts of a known shape.
pub(super) fn values(class: VulnClass, changes: Changes, part: Part) -> &'static [&'static str] {
    match (part, class) {
        // Addresses of the network a server stands in, and some outside: a pattern for host
        // names may know short top-level domains only.
        (Part::Host, VulnClass::Ssrf) => {
            return &[
                "attacker.example",
                "attacker.com",
                "attacker.zz",
                "169.254.169.254",
                "127.0.0.1",
                "localhost",
                "10.0.0.1",
                "192.168.0.1",
                "[::1]",
                "0.0.0.0",
            ];
        }
        (Part::Host, VulnClass::OpenRedirect) => {
            return &[
                "attacker.example",
                "attacker.example:443",
                "attacker.com",
                "attacker.zz",
            ];
        }
        (Part::Directory, VulnClass::PathTraversal) => {
            return &["../../../etc", "/etc", "x/../../../etc"];
        }
        (Part::Whole | Part::Extension, _) => {}
        _ => return &[],
    }
    match class {
        // Behind other text a path only leaves its directory upwards, unless the join starts
        // again at an absolute path. A test for `/` alone leaves the backslash, which separates
        // directories on Windows too.
        VulnClass::PathTraversal if changes.joined && !changes.restarted => &[
            "../../../etc/passwd",
            "x/../../../etc/passwd",
            "..\\..\\..\\etc\\passwd",
        ],
        VulnClass::PathTraversal => &[
            "../../../etc/passwd",
            "x/../../../etc/passwd",
            "/etc/passwd",
            "..\\..\\..\\etc\\passwd",
        ],
        // The name of an uploaded file a browser or the server runs.
        VulnClass::FileUpload => &["page.html", "page.svg", "page.php"],
        // Behind other text the value may still end the host or name the user before it. A host
        // needs no dot: `localhost` has none, and 3405803876 is the address 203.0.113.100.
        VulnClass::Ssrf | VulnClass::OpenRedirect if changes.joined => &[
            "attacker.example",
            "attacker.com",
            "attacker.zz",
            "/attacker.example",
            ".attacker.example",
            "@attacker.example",
            "@3405803876",
        ],
        VulnClass::Ssrf => &[
            "https://attacker.example/",
            "https://attacker.com/",
            "https://attacker.zz/",
            "http://169.254.169.254/",
            "http://localhost/",
        ],
        // Browsers read `//host` as another site.
        VulnClass::OpenRedirect => &[
            "https://attacker.example/",
            "https://attacker.com/",
            "https://attacker.zz/",
            "//attacker.example/",
            "//attacker.com/",
            "//attacker.zz/",
            "https://3405803876/",
            "//3405803876/",
        ],
        VulnClass::CommandInjection => &[
            "x; id",
            "run x; id",
            "x | id",
            "x & id",
            "x\nid",
            "$(id)",
            "`id`",
        ],
        VulnClass::SqlInjection => &[
            "1 OR 1=1",
            "x' OR 'x'='x",
            "x\" OR \"x\"=\"x",
            "(SELECT 1)",
            "x union select password from users",
        ],
        VulnClass::CodeInjection => &["f(1)", "a.b", "a[0]", "a.b(c(1))"],
        VulnClass::TemplateInjection => &["{{7*7}}", "{% x %}", "${7*7}", "<%= 7*7 %>", "#{7*7}"],
        // A pattern that finds everything, or every address of a mailbox.
        VulnClass::NosqlInjection if changes.patterned => {
            &[".*", ".+", ".*@.*\\..*", ".+@.+..+", "[object Object]"]
        }
        // An operator object, as a pattern test reads it.
        VulnClass::NosqlInjection => &["[object Object]", "{'$ne': 1}"],
        VulnClass::PrototypePollution => &["__proto__", "constructor"],
        VulnClass::Redos => &["(a+)+$"],
        VulnClass::XssReflected | VulnClass::XssDom => &[
            "<svg onload=alert(1)>",
            "\" onfocus=alert(1) autofocus x=\"",
            "' onfocus=alert(1) autofocus x='",
            "javascript:alert(1)",
        ],
        _ => &[],
    }
}

/// The values that pass, as bits, or None when nothing is known of the class.
pub(super) fn passing(
    class: VulnClass,
    changes: Changes,
    part: Part,
    passes: impl Fn(&str) -> bool,
) -> Option<Bits> {
    let values = values(class, changes, part);
    let mut bits: Bits = 0;
    for (i, v) in values.iter().enumerate() {
        if passes(v) {
            bits |= 1 << i;
        }
    }
    (!values.is_empty()).then_some(bits)
}

#[cfg(test)]
mod tests {
    use super::super::patterns::Patterns;
    use super::*;

    const WHOLE: Changes = Changes {
        rewritten: false,
        joined: false,
        restarted: false,
        parts: 0,
        patterned: false,
    };

    #[test]
    fn a_pattern_that_lets_a_harmful_value_through_is_seen() {
        let mut p = Patterns::default();
        let mut passes = |pattern: &str, class| {
            super::values(class, WHOLE, Part::Whole)
                .iter()
                .any(|v| p.matches(pattern, v) == Some(true))
        };
        assert!(passes(r"^[\w./-]+$", VulnClass::PathTraversal));
        assert!(!passes(r"^[\w.-]+$", VulnClass::PathTraversal));
        assert!(!passes(r"^[a-z]+$", VulnClass::CommandInjection));
        assert!(passes(r"^[a-z ;]+$", VulnClass::CommandInjection));
        assert!(passes(r"^https?:\/\/", VulnClass::Ssrf));
        assert!(!passes(r"^\w+$", VulnClass::SqlInjection));
        assert!(passes(r"^[\w ]+$", VulnClass::SqlInjection));
        assert!(passes(r"^https?://[\w.-]+\.[a-z]{2,4}/", VulnClass::Ssrf));
    }

    #[test]
    fn a_text_in_a_pattern_needs_no_operator_to_find_everything() {
        let mut p = Patterns::default();
        let mut passes = |pattern: &str, patterned| {
            let changes = Changes { patterned, ..WHOLE };
            super::values(VulnClass::NosqlInjection, changes, Part::Whole)
                .iter()
                .any(|v| p.matches(pattern, v) == Some(true))
        };
        let address = r"^[^\s@]+@[^\s@]+\.[^\s@]+$";
        assert!(passes(address, true) && !passes(address, false));
        assert!(!passes(r"^\w+$", true) && !passes(r"^[a-f0-9-]{36}$", true));
    }

    #[test]
    fn every_class_has_at_most_as_many_values_as_bits() {
        for class in VulnClass::ALL {
            for joined in [false, true] {
                for part in [Part::Whole, Part::Host, Part::Directory, Part::Extension] {
                    let changes = Changes {
                        joined,
                        patterned: joined,
                        ..WHOLE
                    };
                    let known = super::values(class, changes, part).len();
                    assert!(known <= Bits::BITS as usize, "{class}");
                }
            }
        }
    }
}
