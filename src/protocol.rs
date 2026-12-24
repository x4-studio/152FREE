use axum::{
    Json,
    http::StatusCode as Code,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const TTL: u64 = 3600;
pub const MAX_TTL: u64 = 7 * 24 * 3600;
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
pub const MAX_LINE: usize = 64 * 1024;
pub const MAX_RESULT: usize = 2 * 1024 * 1024;
pub const CONCURRENCY: usize = 8;
pub type Result<T> = std::result::Result<T, Error>;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Clone, Debug)]
pub enum Error {
    Unauthorized,
    Invalid,
    Denied,
    Large,
    Missing,
    Busy,
    Internal,
    Transport,
    Source,
    Quota,
    Peer(Uuid, &'static str),
    InvalidReply,
    Duplicate(Uuid),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Unauthorized => (Code::UNAUTHORIZED, "unauthorized"),
            Self::Invalid => (Code::BAD_REQUEST, "invalid_input"),
            Self::Denied => (Code::FORBIDDEN, "denied"),
            Self::Large => (Code::PAYLOAD_TOO_LARGE, "limit_exceeded"),
            Self::Missing => (Code::NOT_FOUND, "unknown_job"),
            Self::Busy => (Code::TOO_MANY_REQUESTS, "busy"),
            Self::Internal => (Code::INTERNAL_SERVER_ERROR, "internal"),
            Self::InvalidReply => (Code::BAD_GATEWAY, "invalid_reply"),
            Self::Transport => (Code::BAD_GATEWAY, "unavailable"),
            Self::Source => (Code::BAD_GATEWAY, "source_unavailable"),
            Self::Quota => (Code::INSUFFICIENT_STORAGE, "storage_limit"),
            Self::Peer(id, reason) => {
                let status = if reason == "peer_busy" {
                    Code::TOO_MANY_REQUESTS
                } else {
                    Code::BAD_GATEWAY
                };
                return (status, Json(json!({"error":reason,"operation_id":id}))).into_response();
            }
            Self::Duplicate(id) => {
                return (
                    Code::CONFLICT,
                    Json(json!({"error":"duplicate","operation_id":id})),
                )
                    .into_response();
            }
        };
        (status, Json(json!({"error":code}))).into_response()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: Uuid,
    pub operation: String,
    pub version: u32,
    pub expires: u64,
}

// A required RawValue preserves explicit null, large integers and empty values.
#[derive(Deserialize, Serialize, Debug)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Ok { result: Box<RawValue> },
    Pending {},
    Error {},
    Interrupted {},
}

#[derive(Deserialize, Serialize, Debug)]
pub struct Reply {
    pub operation_id: Uuid,
    pub operation: String,
    pub version: u32,
    #[serde(flatten)]
    pub outcome: Outcome,
}

impl Job {
    pub fn reply(&self, outcome: Outcome) -> Reply {
        Reply {
            operation_id: self.id,
            operation: self.operation.clone(),
            version: self.version,
            outcome,
        }
    }
    pub fn validate(&self, data: &[u8]) -> Result<Reply> {
        // Decode the envelope directly. Flattening through serde's intermediate
        // representation would lose the original JSON of result.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            operation_id: Uuid,
            operation: String,
            version: u32,
            status: String,
            #[serde(default, deserialize_with = "present")]
            result: Option<Box<RawValue>>,
        }
        fn present<'de, D: serde::Deserializer<'de>>(
            d: D,
        ) -> std::result::Result<Option<Box<RawValue>>, D::Error> {
            Box::<RawValue>::deserialize(d).map(Some)
        }
        let wire: Wire = serde_json::from_slice(data).map_err(|_| Error::InvalidReply)?;
        if self.expires <= now()
            || wire.operation_id != self.id
            || wire.operation != self.operation
            || wire.version != self.version
        {
            return Err(Error::InvalidReply);
        }
        let outcome = match (wire.status.as_str(), wire.result) {
            ("ok", Some(result)) => Outcome::Ok { result },
            ("pending", None) => Outcome::Pending {},
            ("error", None) => Outcome::Error {},
            ("interrupted", None) => Outcome::Interrupted {},
            _ => return Err(Error::InvalidReply),
        };
        Ok(self.reply(outcome))
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let code = match self.outcome {
            Outcome::Pending {} => Code::ACCEPTED,
            Outcome::Ok { .. } => Code::OK,
            Outcome::Error {} | Outcome::Interrupted {} => Code::BAD_GATEWAY,
        };
        (code, Json(self)).into_response()
    }
}

pub async fn read_response(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
        if bytes.len() + chunk.len() > limit {
            return Err(Error::InvalidReply);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_envelope_and_preserves_json() {
        let mut job = Job {
            id: Uuid::new_v4(),
            operation: "test".into(),
            version: 1,
            expires: now() + 5,
        };
        let base = json!({"operation_id":job.id,"operation":"test","version":1,"status":"ok"});
        assert!(job.validate(&serde_json::to_vec(&base).unwrap()).is_err());
        for v in [
            "null",
            "{}",
            "[]",
            "false",
            "0",
            r#""""#,
            "18446744073709551616000",
        ] {
            let raw = format!(
                "{},\"result\":{v}}}",
                base.to_string().trim_end_matches('}')
            );
            let checked = job.validate(raw.as_bytes()).unwrap();
            assert!(
                serde_json::to_string(&checked)
                    .unwrap()
                    .contains(&format!("\"result\":{v}"))
            );
        }
        let mut good = base;
        good["result"] = json!(true);
        for (k, v) in [
            ("operation", json!("other")),
            ("version", json!(2)),
            ("operation_id", json!(Uuid::new_v4())),
            ("status", json!("error")),
            ("extra", json!(null)),
        ] {
            let mut bad = good.clone();
            bad[k] = v;
            assert!(job.validate(&serde_json::to_vec(&bad).unwrap()).is_err())
        }
        job.expires = now();
        assert!(job.validate(&serde_json::to_vec(&good).unwrap()).is_err())
    }
}
