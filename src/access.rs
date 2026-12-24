use crate::{
    AppResult,
    config::{Application, Grant, Ru, valid_name},
    protocol::Error,
};
use axum::http::HeaderMap;
use std::{
    collections::HashSet,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub struct Principal {
    name: String,
    grants: Option<Vec<Grant>>,
    pub monitor: bool,
    window: Mutex<(Instant, u32)>,
    limit: u32,
}

impl Principal {
    pub fn scope(&self, recipient: String) -> String {
        // '#' is forbidden in both client-supplied values and application names.
        if self.name.is_empty() {
            recipient
        } else {
            format!("{}#{recipient}", self.name)
        }
    }
    pub fn permits(&self, op: &str, v: u32) -> bool {
        self.grants
            .as_ref()
            .is_none_or(|grants| grants.iter().any(|g| g.operation == op && g.version == v))
    }
    fn count(&self) -> Result<(), Error> {
        let mut window = self.window.lock().map_err(|_| Error::Internal)?;
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0)
        }
        if window.1 >= self.limit {
            return Err(Error::Busy);
        }
        window.1 += 1;
        Ok(())
    }
}

pub struct Access {
    principals: Vec<Principal>,
    tokens: tokio::sync::watch::Receiver<Vec<Option<String>>>,
}

fn read_tokens(paths: &[String]) -> Vec<Option<String>> {
    let mut keys: Vec<_> = paths
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).ok()?;
            let key = text.trim();
            (key.len() >= 32 && key.bytes().all(|c| c.is_ascii_graphic()))
                .then(|| format!("Bearer {key}"))
        })
        .collect();
    let mut seen = HashSet::new();
    if keys.iter().flatten().any(|key| !seen.insert(key.clone())) {
        keys.fill(None);
    }
    keys
}

impl Access {
    pub fn new(ru: &mut Ru) -> AppResult<Self> {
        let mut paths = Vec::new();
        let mut principals = Vec::new();
        let mut names = HashSet::new();
        let legacy = ru.token_file.is_some();
        if legacy != ru.applications.is_empty() {
            return Err("select either token_file or applications".into());
        }
        if let Some(token_file) = ru.token_file.take() {
            ru.applications.push(Application {
                name: String::new(),
                token_file,
                operations: vec![],
                requests_per_minute: None,
                monitor: true,
            });
        }
        for app in ru.applications.drain(..) {
            if (!legacy && !valid_name(&app.name))
                || !names.insert(app.name.clone())
                || app.requests_per_minute == Some(0)
                || app.operations.iter().any(|g| {
                    !ru.policies
                        .iter()
                        .any(|p| p.operation == g.operation && p.version == g.version)
                })
            {
                return Err("invalid application permissions".into());
            }
            paths.push(app.token_file);
            principals.push(Principal {
                name: app.name,
                grants: (!legacy).then_some(app.operations),
                monitor: app.monitor,
                window: Mutex::new((Instant::now(), 0)),
                limit: app.requests_per_minute.unwrap_or(600),
            });
        }
        let keys = read_tokens(&paths);
        if keys.iter().any(Option::is_none) {
            return Err("missing, invalid or duplicate application key".into());
        }
        let (sender, tokens) = tokio::sync::watch::channel(keys);
        tokio::spawn(async move {
            while !sender.is_closed() {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let files = paths.clone();
                let Ok(next) = tokio::task::spawn_blocking(move || read_tokens(&files)).await
                else {
                    break;
                };
                if *sender.borrow() != next {
                    sender.send_replace(next);
                    eprintln!("application credentials reloaded");
                }
            }
        });
        Ok(Self { principals, tokens })
    }

    pub fn authenticate(&self, headers: &HeaderMap) -> Result<&Principal, Error> {
        let mut values = headers.get_all("authorization").iter();
        let auth = values.next().ok_or(Error::Unauthorized)?.as_bytes();
        if values.next().is_some() {
            return Err(Error::Unauthorized);
        }
        let keys = self.tokens.borrow();
        let mut matched = None;
        for (principal, key) in self.principals.iter().zip(keys.iter()) {
            if let Some(secret) = key
                && bool::from(secret.as_bytes().ct_eq(auth))
            {
                matched = Some(principal)
            }
        }
        let principal = matched.ok_or(Error::Unauthorized)?;
        principal.count()?;
        Ok(principal)
    }
}
