//! Local read-only adapter for a fixed snapshot. No caller-supplied URL,
//! headers, recipient, job ID or query parameters reach the source.
use crate::{AppResult, config::SourceConfig, protocol::*};
use axum::body::Body;
use reqwest::{Client, Url, header};
use std::time::Duration;

pub struct Source {
    url: Url,
    client: Client,
}

pub fn local_url(raw: &str) -> AppResult<Url> {
    let url = Url::parse(raw)?;
    if url.scheme() != "http"
        || !matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("source must be a fixed loopback HTTP endpoint".into());
    }
    Ok(url)
}

impl Source {
    pub fn new(config: SourceConfig) -> AppResult<Self> {
        let url = local_url(&config.url)?;
        let mut headers = header::HeaderMap::new();
        if let Some(path) = config.token_file {
            let secret = std::fs::read_to_string(path)?;
            let secret = secret.trim();
            if secret.is_empty() || !secret.bytes().all(|c| c.is_ascii_graphic()) {
                return Err("invalid source token".into());
            }
            let mut auth = header::HeaderValue::from_str(&format!("Bearer {secret}"))?;
            auth.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, auth);
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(50))
            .build()?;
        Ok(Self { url, client })
    }

    pub async fn read(&self) -> Result<Body> {
        let response = self
            .client
            .get(self.url.clone())
            .header(header::ACCEPT, "application/x-ndjson")
            .send()
            .await
            .map_err(|_| Error::Source)?;
        let headers = response.headers();
        let mime = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .unwrap_or_default()
            .trim();
        // Require explicit framing. Closing a socket mid-record must not be
        // mistaken for a successfully completed, shorter snapshot.
        let chunked = headers
            .get(header::TRANSFER_ENCODING)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"chunked"));
        if response.status() != 200
            || !mime.eq_ignore_ascii_case("application/x-ndjson")
            || headers.contains_key(header::CONTENT_ENCODING)
            || headers.contains_key(header::CONTENT_RANGE)
            || (response.content_length().is_none() && !chunked)
        {
            return Err(Error::Source);
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_INPUT as u64)
        {
            return Err(Error::Large);
        }
        Ok(Body::from_stream(response.bytes_stream()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_non_local_or_ambiguous_source() {
        for url in [
            "http://example.org/data",
            "http://localhost/data",
            "http://192.0.2.1/data",
            "http://user@127.0.0.1/data",
            "http://127.0.0.1/data?url=other",
            "http://127.0.0.1/data#other",
            "file:///data",
        ] {
            assert!(
                Source::new(SourceConfig {
                    url: url.into(),
                    token_file: None
                })
                .is_err()
            );
        }
    }
}
