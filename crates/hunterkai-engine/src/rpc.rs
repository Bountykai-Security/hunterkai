//! JSON-RPC 2.0 messages of the sidecar (`docs/rpc.md`, sections 1 and 1.2).
//!
//! One message per line: UTF-8 JSON terminated by `\n` (`\r\n` accepted on input). Requests are
//! at most [`MAX_REQUEST_BYTES`]; a line the engine writes is at most [`MAX_MESSAGE_BYTES`].
//! Errors carry a stable `data.kind`.

use std::io::{self, BufRead};

use serde_json::{Value, json};

/// Largest request line accepted from the client.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// Largest line the engine writes.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// A JSON-RPC error with its stable kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub kind: &'static str,
    /// Engine-written English.
    pub message: String,
}

impl RpcError {
    fn new(code: i64, kind: &'static str, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            kind,
            message: message.into(),
        }
    }

    pub fn parse_error() -> RpcError {
        RpcError::new(-32700, "parse_error", "the line is not valid JSON")
    }

    pub fn invalid_request(message: impl Into<String>) -> RpcError {
        RpcError::new(-32600, "invalid_request", message)
    }

    pub fn method_not_found(method: &str) -> RpcError {
        let shown: String = method.chars().take(64).collect();
        RpcError::new(
            -32601,
            "method_not_found",
            format!("unknown method {shown:?}"),
        )
    }

    pub fn invalid_params(message: impl Into<String>) -> RpcError {
        RpcError::new(-32602, "invalid_params", message)
    }

    pub fn internal(message: impl Into<String>) -> RpcError {
        RpcError::new(-32603, "internal_error", message)
    }

    pub fn not_initialized() -> RpcError {
        RpcError::new(
            -32001,
            "not_initialized",
            "the first request must be initialize",
        )
    }

    pub fn unknown_scan(scan_id: &str) -> RpcError {
        let shown: String = scan_id.chars().take(128).collect();
        RpcError::new(-32002, "unknown_scan", format!("no scan with id {shown:?}"))
    }

    /// No complete scan of a root (`explain` with `root`).
    pub fn no_scan_of_root() -> RpcError {
        RpcError::new(
            -32002,
            "unknown_scan",
            "no completed scan of this root in the state directory",
        )
    }

    pub fn unknown_finding(id: &str) -> RpcError {
        let shown: String = id.chars().take(64).collect();
        RpcError::new(
            -32003,
            "unknown_finding",
            format!("no finding {shown:?} in this scan"),
        )
    }

    pub fn scan_failed(message: impl Into<String>) -> RpcError {
        RpcError::new(-32004, "scan_failed", message)
    }

    pub fn output_failed(message: impl Into<String>) -> RpcError {
        RpcError::new(-32005, "output_failed", message)
    }

    pub fn shutting_down() -> RpcError {
        RpcError::new(-32006, "shutting_down", "the engine is shutting down")
    }

    pub fn not_applicable(message: impl Into<String>) -> RpcError {
        RpcError::new(-32007, "not_applicable", message)
    }
}

/// One parsed line.
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    /// A request: answered exactly once.
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    /// A notification (no id): never answered.
    Notification { method: String },
    /// A line that is not a valid request; answered with this error.
    Invalid { id: Value, error: RpcError },
}

/// True for an id the engine can echo: a number or a string.
fn valid_id(v: &Value) -> bool {
    matches!(v, Value::Number(_) | Value::String(_))
}

/// Parse one line (without its line break).
pub fn parse_line(line: &[u8]) -> Incoming {
    let invalid = |id: Value, message: &str| Incoming::Invalid {
        id,
        error: RpcError::invalid_request(message),
    };
    let value: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(_) => {
            return Incoming::Invalid {
                id: Value::Null,
                error: RpcError::parse_error(),
            };
        }
    };
    let Value::Object(mut obj) = value else {
        return match value {
            Value::Array(_) => invalid(Value::Null, "batches are not supported"),
            _ => invalid(Value::Null, "a request must be a JSON object"),
        };
    };
    let id = match obj.remove("id") {
        None => None,
        Some(v) if valid_id(&v) => Some(v),
        Some(_) => return invalid(Value::Null, "the id must be a number or a string"),
    };
    let echo = id.clone().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return invalid(echo, "the jsonrpc member must be \"2.0\"");
    }
    let Some(Value::String(method)) = obj.remove("method") else {
        return invalid(echo, "the method must be a string");
    };
    let params = obj.remove("params");
    if let Some(p) = &params
        && !matches!(p, Value::Object(_) | Value::Null)
    {
        return Incoming::Invalid {
            id: echo,
            error: RpcError::invalid_params("params must be an object"),
        };
    }
    match id {
        Some(id) => Incoming::Request {
            id,
            method,
            params: params.filter(|p| !p.is_null()),
        },
        None => Incoming::Notification { method },
    }
}

/// A success response.
pub fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// An error response.
pub fn error(id: &Value, e: &RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": e.code, "message": e.message, "data": {"kind": e.kind}},
    })
}

/// A notification.
pub fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

/// Encode a message as one line (with its `\n`). A response too large for one line becomes an
/// internal error for the same id.
pub fn encode(message: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(message).unwrap_or_default();
    if bytes.len() + 1 > MAX_MESSAGE_BYTES || bytes.is_empty() {
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let e = RpcError::internal(
            "the result is larger than one message; ask for less (a smaller limit, or an output file)",
        );
        bytes = serde_json::to_vec(&error(&id, &e)).unwrap_or_default();
    }
    bytes.push(b'\n');
    bytes
}

/// One line read from the client.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// The line's bytes, without the line break.
    Text(Vec<u8>),
    /// The line was longer than allowed; its bytes were discarded.
    TooLong,
}

/// Read one line of at most `max` bytes (a trailing `\r` is dropped). `Ok(None)` at the end of
/// the input. A longer line is consumed up to its line break and reported as [`Line::TooLong`].
pub fn read_line<R: BufRead>(r: &mut R, max: usize) -> io::Result<Option<Line>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = match r.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            if !any {
                return Ok(None);
            }
            break;
        }
        any = true;
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > max {
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        r.consume(if done { take + 1 } else { take });
        if done {
            break;
        }
    }
    if too_long {
        return Ok(Some(Line::TooLong));
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(Line::Text(buf)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_invalid_lines_parse() {
        let r =
            parse_line(br#"{"jsonrpc":"2.0","id":7,"method":"findings","params":{"scan_id":"s"}}"#);
        assert!(matches!(r, Incoming::Request { ref method, .. } if method == "findings"));
        assert_eq!(
            parse_line(b"{not json"),
            Incoming::Invalid {
                id: Value::Null,
                error: RpcError::parse_error()
            }
        );
        match parse_line(br#"[{"jsonrpc":"2.0","id":1,"method":"x"}]"#) {
            Incoming::Invalid { id, error } => {
                assert_eq!(id, Value::Null);
                assert_eq!(error.code, -32600);
            }
            other => panic!("{other:?}"),
        }
        match parse_line(br#"{"jsonrpc":"1.0","id":3,"method":"x"}"#) {
            Incoming::Invalid { id, error } => {
                assert_eq!(id, json!(3));
                assert_eq!(error.kind, "invalid_request");
            }
            other => panic!("{other:?}"),
        }
        match parse_line(br#"{"jsonrpc":"2.0","id":4,"method":"x","params":[1]}"#) {
            Incoming::Invalid { error, .. } => assert_eq!(error.kind, "invalid_params"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            parse_line(br#"{"jsonrpc":"2.0","method":"note"}"#),
            Incoming::Notification {
                method: "note".into()
            }
        );
        assert!(matches!(
            parse_line(br#"{"jsonrpc":"2.0","id":{"a":1},"method":"x"}"#),
            Incoming::Invalid {
                id: Value::Null,
                ..
            }
        ));
    }

    #[test]
    fn lines_are_bounded_and_crlf_is_accepted() {
        let input = b"first\r\nsecond\n0123456789\nlast";
        let mut r = &input[..];
        assert_eq!(
            read_line(&mut r, 8).unwrap(),
            Some(Line::Text(b"first".to_vec()))
        );
        assert_eq!(
            read_line(&mut r, 8).unwrap(),
            Some(Line::Text(b"second".to_vec()))
        );
        assert_eq!(read_line(&mut r, 8).unwrap(), Some(Line::TooLong));
        assert_eq!(
            read_line(&mut r, 8).unwrap(),
            Some(Line::Text(b"last".to_vec()))
        );
        assert_eq!(read_line(&mut r, 8).unwrap(), None);
    }

    #[test]
    fn messages_are_single_lines() {
        let m = result(&json!(1), json!({"text": "a\nb"}));
        let bytes = encode(&m);
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 1);
        assert_eq!(bytes.last(), Some(&b'\n'));
        let e = error(&json!(2), &RpcError::unknown_scan("s-1"));
        assert_eq!(e["error"]["code"], -32002);
        assert_eq!(e["error"]["data"]["kind"], "unknown_scan");
    }
}
