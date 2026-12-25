//! The messages: JSON-RPC 2.0, as the versions of the protocol use it.
//!
//! Sources: the specification of the Model Context Protocol with its schema,
//! in the versions 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 and
//! 2024-11-05 (modelcontextprotocol.io), and the specification of JSON-RPC
//! 2.0 (jsonrpc.org).

use serde_json::{json, Map, Value};

/// The deepest that brackets of a message may lie in one another.
pub(super) const DEEPEST: usize = 32;
/// The most messages in one batch.
pub(super) const MOST_IN_BATCH: usize = 50;
/// The most bytes of a word of the client that an error repeats.
const MOST_REPEATED: usize = 100;

/// The member of `_meta` in which a request states its version.
pub(super) const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// The member of `_meta` that states what the client can do.
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// The member of `_meta` that names the server.
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
/// The member of `_meta` that names a subscription.
const META_SUBSCRIPTION: &str = "io.modelcontextprotocol/subscriptionId";

/// The version of the protocol that a request is answered in. The order is
/// that of their dates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Version {
    /// 2024-11-05
    V2024November,
    /// 2025-03-26: marks on tools, batches
    V2025March,
    /// 2025-06-18: structured answers, no more batches
    V2025June,
    /// 2025-11-25
    V2025November,
    /// 2026-07-28: no handshake, every request states its version
    V2026July,
}

impl Version {
    /// Every version, the newest first.
    pub(super) const ALL: [Self; 5] = [
        Self::V2026July,
        Self::V2025November,
        Self::V2025June,
        Self::V2025March,
        Self::V2024November,
    ];
    /// The newest version that is agreed on with `initialize`.
    pub(super) const BY_HANDSHAKE: Self = Self::V2025November;

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::V2024November => "2024-11-05",
            Self::V2025March => "2025-03-26",
            Self::V2025June => "2025-06-18",
            Self::V2025November => "2025-11-25",
            Self::V2026July => "2026-07-28",
        }
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == text)
    }

    /// Whether it is agreed on with `initialize`, once for all requests.
    pub(super) fn has_handshake(self) -> bool {
        self <= Self::BY_HANDSHAKE
    }

    /// Whether several messages may stand in one line, as an array.
    pub(super) fn has_batches(self) -> bool {
        self == Self::V2025March
    }

    /// Whether a tool states by marks what it does.
    pub(super) fn has_marks(self) -> bool {
        self >= Self::V2025March
    }

    /// Whether an answer of a tool is an object, with a schema for it.
    pub(super) fn has_structured_answers(self) -> bool {
        self >= Self::V2025June
    }

    /// Whether an error without a known request has `null` for its
    /// identifier, as JSON-RPC says. The schemas from 2025-11-25 on leave the
    /// member out.
    fn has_null_for_unknown(self) -> bool {
        self <= Self::V2025June
    }
}

/// An error of the protocol: its code, a sentence, and more for programs.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Fault {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl Fault {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// The line is no JSON.
    pub(super) fn parse(message: impl Into<String>) -> Self {
        Self::new(-32700, message)
    }

    /// The JSON is no request.
    pub(super) fn request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }

    /// There is no such method.
    pub(super) fn method(method: &str, version: Version) -> Self {
        Self::new(
            -32601,
            format!(
                "Version {} of the protocol has no method {:?} here",
                version.as_str(),
                repeated(method)
            ),
        )
    }

    /// The method cannot work with these parameters.
    pub(super) fn params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }

    /// The version that a request states is none that it can state.
    fn version(asked: &str) -> Self {
        // A version with a handshake is served, but not in this way: naming it
        // here would send the client round in a circle.
        let known = Version::parse(asked).is_some();
        let supported: Vec<&str> = Version::ALL
            .into_iter()
            .filter(|v| !known || !v.has_handshake())
            .map(Version::as_str)
            .collect();
        let message = if known {
            "This version is agreed on with initialize, not in each request"
        } else {
            "Unsupported protocol version"
        };
        Self {
            code: -32022,
            message: message.to_string(),
            data: Some(json!({ "supported": supported, "requested": repeated(asked) })),
        }
    }
}

/// A word of the client as an error repeats it: not longer than needed.
fn repeated(word: &str) -> String {
    super::text::clean(word, MOST_REPEATED)
}

/// One message of the client.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Message {
    /// It waits for an answer
    Request {
        id: Value,
        method: String,
        params: Map<String, Value>,
    },
    /// It waits for none
    Notification {
        method: String,
        params: Map<String, Value>,
    },
    /// An answer to a request that this server never sends
    Answer,
    /// No message. An answer goes to the identifier, where one could be read
    Wrong { id: Option<Value>, fault: Fault },
}

/// How deep the brackets of a JSON text lie in one another. Those in quotes do
/// not count.
fn depth(text: &[u8]) -> usize {
    let (mut open, mut most) = (0usize, 0usize);
    let (mut quoted, mut escaped) = (false, false);
    for byte in text {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'[' | b'{' if !quoted => {
                open += 1;
                most = most.max(open);
            }
            b']' | b'}' if !quoted => open = open.saturating_sub(1),
            _ => {}
        }
    }
    most
}

/// The identifier of a request: a text or a whole number. `None` for a value
/// that cannot be one.
fn identifier(value: Option<&Value>) -> Option<Value> {
    value
        .filter(|id| id.is_string() || id.is_i64() || id.is_u64())
        .cloned()
}

/// Why a line is no JSON message, with the identifier where it could be read.
pub(super) type Unread = Box<(Option<Value>, Fault)>;

/// A line of the client as JSON.
pub(super) fn parse(line: &[u8]) -> Result<Value, Unread> {
    let too_deep = depth(line) > DEEPEST;
    let deep = |id| {
        let text = format!("The message lies more than {DEEPEST} brackets deep");
        Err(Box::new((id, Fault::request(text))))
    };
    // The library has a bound of its own for the depth, far above this one.
    match serde_json::from_slice::<Value>(line) {
        Ok(value) if too_deep => deep(identifier(value.get("id"))),
        Ok(value) => Ok(value),
        Err(_) if too_deep => deep(None),
        // Its words are not repeated: only where it stopped.
        Err(e) => {
            let text = format!("The line is no JSON (byte {})", e.column());
            Err(Box::new((None, Fault::parse(text))))
        }
    }
}

/// What one JSON value is as a message.
pub(super) fn message(value: Value) -> Message {
    let Value::Object(mut object) = value else {
        return Message::Wrong {
            id: None,
            fault: Fault::request("A message is a JSON object"),
        };
    };
    let id = identifier(object.get("id"));
    let wrong = |fault| Message::Wrong {
        id: id.clone(),
        fault: Fault::request(fault),
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return wrong("A message has the member jsonrpc with the value \"2.0\"");
    }
    let method = match object.remove("method") {
        Some(Value::String(method)) => method,
        None if object.contains_key("result") || object.contains_key("error") => {
            return Message::Answer
        }
        _ => return wrong("A request has a method, which is a text"),
    };
    let params = match object.remove("params") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(params)) => params,
        Some(Value::Array(_)) if id.is_some() => {
            return Message::Wrong {
                id,
                fault: Fault::params("The parameters are an object, not a list"),
            }
        }
        Some(_) => return wrong("The parameters are an object"),
    };
    match (object.contains_key("id"), id) {
        (false, _) => Message::Notification { method, params },
        (true, Some(id)) => Message::Request { id, method, params },
        (true, None) => Message::Wrong {
            id: None,
            fault: Fault::request("The identifier of a request is a text or a whole number"),
        },
    }
}

/// The version that a request states for itself. `None` when it states none.
pub(super) fn stated_version(params: &Map<String, Value>) -> Result<Option<Version>, Fault> {
    let Some(meta) = params.get("_meta") else {
        return Ok(None);
    };
    let Some(meta) = meta.as_object() else {
        return Err(Fault::params("The member _meta is an object"));
    };
    let asked = match meta.get(META_VERSION) {
        None => return Ok(None),
        Some(Value::String(asked)) => asked,
        Some(_) => return Err(Fault::params(format!("{META_VERSION} is a text"))),
    };
    let version = Version::parse(asked)
        .filter(|version| !version.has_handshake())
        .ok_or_else(|| Fault::version(asked))?;
    if !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(Fault::params(format!(
            "A request of version {} states {META_CAPABILITIES} in _meta, an object",
            version.as_str()
        )));
    }
    Ok(Some(version))
}

/// What a client gives so that it hears how far its request is.
pub(super) fn progress_token(params: &Map<String, Value>) -> Result<Option<Value>, Fault> {
    let token = params
        .get("_meta")
        .and_then(|meta| meta.get("progressToken"));
    match token {
        None => Ok(None),
        Some(token) => identifier(Some(token))
            .map(Some)
            .ok_or_else(|| Fault::params("progressToken is a text or a whole number")),
    }
}

/// Who answers. The newest version repeats it in every result.
pub(super) fn server_info(version: Version) -> Value {
    let mut info = Map::new();
    info.insert("name".to_string(), json!(crate::TOOL_NAME));
    if version >= Version::V2025June {
        info.insert("title".to_string(), json!("Cryptography in files (CBOM)"));
    }
    info.insert("version".to_string(), json!(crate::TOOL_VERSION));
    Value::Object(info)
}

/// The answer to a request that could be met.
pub(super) fn result(version: Version, id: &Value, mut body: Map<String, Value>) -> Value {
    if !version.has_handshake() {
        body.insert("resultType".to_string(), json!("complete"));
        let meta = body.entry("_meta").or_insert_with(|| json!({}));
        if let Some(meta) = meta.as_object_mut() {
            meta.insert(META_SERVER.to_string(), server_info(version));
        }
    }
    json!({ "jsonrpc": "2.0", "id": id, "result": body })
}

/// The answer to a request that could not be met, or to no request at all.
pub(super) fn error(version: Option<Version>, id: Option<&Value>, fault: &Fault) -> Value {
    let mut answer = Map::new();
    answer.insert("jsonrpc".to_string(), json!("2.0"));
    match id {
        Some(id) => {
            answer.insert("id".to_string(), id.clone());
        }
        None if version.is_some_and(Version::has_null_for_unknown) => {
            answer.insert("id".to_string(), Value::Null);
        }
        None => {}
    }
    let mut error = Map::new();
    error.insert("code".to_string(), json!(fault.code));
    error.insert("message".to_string(), json!(fault.message));
    if let Some(data) = &fault.data {
        error.insert("data".to_string(), data.clone());
    }
    answer.insert("error".to_string(), Value::Object(error));
    Value::Object(answer)
}

/// How far a request is. The words are those of this tool.
pub(super) fn progress(version: Version, token: &Value, done: u64, words: &str) -> Value {
    let mut params = Map::new();
    params.insert("progressToken".to_string(), token.clone());
    params.insert("progress".to_string(), json!(done));
    if version >= Version::V2025March {
        params.insert("message".to_string(), json!(words));
    }
    json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": params })
}

/// The first message of a subscription. This server has no changes to tell
/// of, so it takes on none of those that were asked for.
pub(super) fn acknowledged(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/subscriptions/acknowledged",
        "params": { "_meta": { META_SUBSCRIPTION: id }, "notifications": {} }
    })
}

/// The last message of a subscription, when the server ends.
pub(super) fn subscription_ended(id: &Value) -> Value {
    let mut body = Map::new();
    body.insert("_meta".to_string(), json!({ META_SUBSCRIPTION: id }));
    result(Version::V2026July, id, body)
}
