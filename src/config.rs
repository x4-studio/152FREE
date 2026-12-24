use serde::Deserialize;
use std::{collections::BTreeMap, net::SocketAddr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub database: String,
    pub database_key_file: Option<String>,
    pub database_mib: Option<u32>,
    pub reserve_mib: Option<u32>,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub ru: Option<Ru>,
    pub foreign: Option<Foreign>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ru {
    pub token_file: Option<String>,
    #[serde(default)]
    pub applications: Vec<Application>,
    pub unix_socket: Option<String>,
    pub peer: String,
    pub policies: Vec<Policy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub name: String,
    pub token_file: String,
    pub operations: Vec<Grant>,
    pub requests_per_minute: Option<u32>,
    #[serde(default)]
    pub monitor: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub operation: String,
    pub version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Foreign {
    pub ru_cert: String,
    pub handlers: Vec<Handler>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handler {
    pub operation: String,
    pub version: u32,
    pub url: String,
    #[serde(default)]
    pub idempotent: bool,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Admission {
    #[default]
    Batch,
    Independent,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Integer,
    Boolean,
    Number,
    String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub operation: String,
    pub version: u32,
    #[serde(default)]
    pub allow_export: bool,
    #[serde(default)]
    pub admission: Admission,
    pub ttl_seconds: Option<u64>,
    pub fields: BTreeMap<String, Kind>,
    pub require_true: Option<String>,
    pub max_rows: usize,
    pub min_rows: usize,
    pub source: Option<SourceConfig>,
    #[serde(default)]
    pub constraints: BTreeMap<String, Constraint>,
    pub review_url: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraint {
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub max_chars: Option<usize>,
    pub choices: Option<Vec<serde_json::Value>>,
}

impl Constraint {
    pub fn permits(&self, value: &serde_json::Value) -> bool {
        let bound = |n: i64, lower: bool| {
            if let Some(i) = value.as_i64() {
                if lower { i >= n } else { i <= n }
            } else if value.is_u64() {
                lower
            } else {
                value
                    .as_f64()
                    .is_some_and(|x| if lower { x >= n as f64 } else { x <= n as f64 })
            }
        };
        self.min.is_none_or(|n| bound(n, true))
            && self.max.is_none_or(|n| bound(n, false))
            && self
                .max_chars
                .is_none_or(|n| value.as_str().is_some_and(|s| s.chars().count() <= n))
            && self.choices.as_ref().is_none_or(|set| set.contains(value))
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub url: String,
    pub token_file: Option<String>,
}

pub fn valid_name(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && s != "."
        && s != ".."
}

impl Policy {
    pub fn valid(&self) -> bool {
        valid_name(&self.operation)
            && self.version > 0
            && !self.fields.is_empty()
            && self.fields.keys().all(|k| !k.is_empty())
            && self.min_rows > 0
            && self.min_rows <= self.max_rows
            && self.max_rows <= 1_000_000
            && (self.admission == Admission::Batch || self.min_rows == 1)
            && (self.review_url.is_none() || self.admission == Admission::Batch)
            && self
                .ttl_seconds
                .is_none_or(|s| (60..=crate::protocol::MAX_TTL).contains(&s))
            && self.constraints.iter().all(|(field, rule)| {
                let Some(kind) = self.fields.get(field) else {
                    return false;
                };
                (rule.max_chars.is_none() || matches!(kind, Kind::String))
                    && ((rule.min.is_none() && rule.max.is_none())
                        || matches!(kind, Kind::Integer | Kind::Number))
                    && rule.min.zip(rule.max).is_none_or(|(a, b)| a <= b)
                    && rule.choices.as_ref().is_none_or(|v| {
                        !v.is_empty()
                            && v.iter()
                                .all(|x| !x.is_null() && !x.is_object() && !x.is_array())
                    })
            })
            && self
                .require_true
                .as_ref()
                .is_none_or(|k| !k.is_empty() && !self.fields.contains_key(k))
    }
}
