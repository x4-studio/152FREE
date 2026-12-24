use crate::{
    AppResult,
    access::Access,
    config::{Admission, Config, Policy},
    input::pump,
    protocol::*,
    source::Source,
    store::Store,
    transport,
};
use axum::{
    Router,
    body::Body,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, Version},
    routing::{get, post},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    fs::File,
    io::{AsyncSeekExt, BufWriter},
    sync::Semaphore,
    time::timeout,
};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

struct App {
    db: Store,
    policies: HashMap<(String, u32), (Policy, Option<Source>)>,
    access: Access,
    reviewer: reqwest::Client,
    peer: String,
    client: tokio::sync::watch::Receiver<reqwest::Client>,
    slots: Semaphore,
}

pub async fn serve(config: Config, db: Store) -> AppResult<()> {
    let client = transport::client(&config)?;
    let mut ru = config.ru.ok_or("missing ru")?;
    let access = Access::new(&mut ru)?;
    let peer = reqwest::Url::parse(&ru.peer)?;
    if peer.scheme() != "https"
        || peer.path() != "/"
        || peer.query().is_some()
        || peer.fragment().is_some()
        || !peer.username().is_empty()
        || peer.password().is_some()
        || peer.host().is_none()
    {
        return Err("invalid HTTPS origin".into());
    }
    let mut policies = HashMap::new();
    for p in ru.policies {
        if let Some(url) = &p.review_url {
            crate::source::local_url(url)?;
        }
        let source = p.source.clone().map(Source::new).transpose()?;
        if !p.valid()
            || policies
                .insert((p.operation.clone(), p.version), (p, source))
                .is_some()
        {
            return Err("invalid or duplicate policy".into());
        }
    }
    let app = Arc::new(App {
        db,
        policies,
        client,
        access,
        reviewer: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?,
        peer: peer.origin().ascii_serialization(),
        slots: Semaphore::new(CONCURRENCY),
    });
    let router = Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/jobs/{op}/{version}", post(submit))
        .route("/v1/source-jobs/{op}/{version}", post(submit_source))
        .route("/v1/jobs/{id}", get(status))
        .layer(axum::middleware::from_fn(observe))
        .with_state(app);
    if let Some(socket) = ru.unix_socket {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let listener = tokio::net::UnixListener::bind(&socket)?;
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))?;
            axum::serve(listener, router).await?;
            return Ok(());
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            return Err("unix_socket requires Unix".into());
        }
    }
    if config.listen.ip().is_unspecified() {
        return Err("bind RU to a dedicated local address".into());
    }
    axum::serve(tokio::net::TcpListener::bind(config.listen).await?, router).await?;
    Ok(())
}

use std::sync::atomic::{AtomicU64, Ordering};
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
async fn observe(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let response = next.run(req).await;
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    if !response.status().is_success() {
        FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    response
}

async fn health(State(app): State<Arc<App>>) -> Result<&'static str> {
    app.db.ready().await?;
    Ok("ok")
}

async fn metrics(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<String> {
    if !app.access.authenticate(&headers)?.monitor {
        return Err(Error::Denied);
    }
    let mut report = app.db.metrics().await?;
    report.push_str(&format!(
        "gate_slots_free {}\ngate_requests_total {}\ngate_failures_total {}\n",
        app.slots.available_permits(),
        REQUESTS.load(Ordering::Relaxed),
        FAILURES.load(Ordering::Relaxed)
    ));
    Ok(report)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::Invalid)?;
    if values.next().is_some() || value.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(value)
}

fn local(headers: &HeaderMap, name: &str) -> Result<String> {
    let s = header(headers, name)?;
    if s.len() > 128
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
    {
        return Err(Error::Invalid);
    }
    Ok(s.into())
}

impl App {
    async fn review(&self, url: &str, file: &mut File) -> Result<()> {
        let size = file.stream_position().await.map_err(|_| Error::Internal)?;
        file.rewind().await.map_err(|_| Error::Internal)?;
        let reader = file.try_clone().await.map_err(|_| Error::Internal)?;
        use tokio::io::AsyncReadExt;
        let response = self
            .reviewer
            .post(url)
            .header("content-type", "application/x-ndjson")
            .header("content-length", size - 5)
            .body(reqwest::Body::wrap_stream(ReaderStream::new(
                reader.take(size - 5),
            )))
            .send()
            .await
            .map_err(|_| Error::Denied)?;
        if response.status() != 200 {
            return Err(Error::Denied);
        }
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Decision {
            allow: bool,
        }
        let bytes = read_response(response, 256)
            .await
            .map_err(|_| Error::Denied)?;
        if !serde_json::from_slice::<Decision>(&bytes).is_ok_and(|r| r.allow) {
            return Err(Error::Denied);
        }
        Ok(())
    }

    async fn exchange(&self, j: &Job, body: Option<reqwest::Body>) -> Result<Reply> {
        let path = format!("{}/v1/jobs/{}", self.peer, j.id);
        let poll = body.is_none();
        let client = self.client.borrow().clone();
        let request = match body {
            Some(data) => client
                .put(format!(
                    "{path}/{}/{}/{}",
                    j.operation, j.version, j.expires
                ))
                .header("content-type", "application/x-ndjson")
                .body(data),
            None => client.get(path),
        };
        let response = request.send().await.map_err(|e| {
            let mut err = std::error::Error::source(&e);
            while let Some(cause) = err {
                if cause.is::<rustls::Error>()
                    || cause.downcast_ref::<std::io::Error>().is_some_and(|io|
                        io.get_ref().is_some_and(|inner|inner.is::<rustls::Error>())
                        || (e.is_connect() && io.kind()==std::io::ErrorKind::InvalidData))
                    // Some connector layers wrap rustls in a string-only error.
                    || cause.to_string().contains("invalid peer certificate")
                {
                    return Error::Peer(j.id, "tls_failed");
                }
                err = cause.source();
            }
            Error::Transport
        })?;
        if response.version() != Version::HTTP_2 {
            return Err(Error::InvalidReply);
        }
        let status = response.status().as_u16();
        match status {
            404 if poll => return Err(Error::Missing),
            429 => return Err(Error::Peer(j.id, "peer_busy")),
            507 => return Err(Error::Peer(j.id, "peer_storage")),
            200 | 202 | 502 => {}
            _ => return Err(Error::InvalidReply),
        }
        let bytes = read_response(response, MAX_RESULT + 1024).await?;
        let reply = j.validate(&bytes)?;
        match (&reply.outcome, status) {
            (Outcome::Ok { .. }, 200)
            | (Outcome::Pending {}, 202)
            | (Outcome::Error {} | Outcome::Interrupted {}, 502) => Ok(reply),
            _ => Err(Error::InvalidReply),
        }
    }

    async fn upload(&self, j: &Job, file: &mut File) -> Result<Reply> {
        file.rewind().await.map_err(|_| Error::Internal)?;
        let reader = file.try_clone().await.map_err(|_| Error::Internal)?;
        self.exchange(
            j,
            Some(reqwest::Body::wrap_stream(ReaderStream::with_capacity(
                reader, MAX_LINE,
            ))),
        )
        .await
    }
}

async fn status(
    State(app): State<Arc<App>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Reply> {
    let principal = app.access.authenticate(&headers)?;
    let recipient = principal.scope(local(&headers, "x-recipient")?);
    let _slot = app.slots.try_acquire().map_err(|_| Error::Busy)?;
    let (job, reply) = app.db.get(id, recipient).await?;
    if !principal.permits(&job.operation, job.version) {
        return Err(Error::Missing);
    }
    if let Some(reply) = reply {
        return Ok(reply);
    }
    match app.exchange(&job, None).await {
        Ok(reply) => app.db.finish(&job, reply).await,
        Err(Error::Missing | Error::Transport | Error::Busy) => Ok(job.reply(Outcome::Pending {})),
        Err(e) => Err(e),
    }
}

async fn submit(
    State(app): State<Arc<App>>,
    Path(operation): Path<(String, u32)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Reply> {
    run(&app, operation, headers, Some(body)).await
}

async fn submit_source(
    State(app): State<Arc<App>>,
    Path(operation): Path<(String, u32)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Result<Reply> {
    if query.is_some() || !axum::body::HttpBody::is_end_stream(&body) {
        return Err(Error::Invalid);
    }
    run(&app, operation, headers, None).await
}

async fn run(
    app: &App,
    (operation, version): (String, u32),
    headers: HeaderMap,
    input: Option<Body>,
) -> Result<Reply> {
    let principal = app.access.authenticate(&headers)?;
    if !principal.permits(&operation, version) {
        return Err(Error::Denied);
    }
    let recipient = principal.scope(local(&headers, "x-recipient")?);
    let key = local(&headers, "idempotency-key")?;
    let _slot = app.slots.try_acquire().map_err(|_| Error::Busy)?;
    let (policy, source) = app
        .policies
        .get(&(operation.clone(), version))
        .filter(|(p, s)| p.allow_export && s.is_some() == input.is_none())
        .ok_or(Error::Denied)?;
    let retry = if headers.contains_key("x-retry-operation") {
        if policy.admission != Admission::Batch {
            return Err(Error::Invalid);
        }
        Some(Uuid::parse_str(header(&headers, "x-retry-operation")?).map_err(|_| Error::Invalid)?)
    } else {
        None
    };
    app.db.ready().await?;
    let (body, single) = match (input, source) {
        (None, Some(source)) => {
            // Avoid an expensive source read on known duplicates. claim()
            // below remains the atomic guard for simultaneous requests.
            app.db
                .check_source_key(
                    recipient.clone(),
                    key.clone(),
                    retry,
                    operation.clone(),
                    version,
                )
                .await?;
            (source.read().await?, false)
        }
        (Some(body), None) => {
            let single = match header(&headers, "content-type")?
                .split(';')
                .next()
                .unwrap()
                .trim()
            {
                "application/json" => true,
                "application/x-ndjson" => false,
                _ => return Err(Error::Invalid),
            };
            (body, single)
        }
        _ => return Err(Error::Denied),
    };
    let (mut batch, stream, digest) = if policy.admission == Admission::Batch {
        let mut file = File::from_std(tempfile::tempfile().map_err(|_| Error::Internal)?);
        let hash = timeout(
            Duration::from_secs(60),
            pump(
                body,
                single,
                policy,
                BufWriter::with_capacity(MAX_LINE, &mut file),
            ),
        )
        .await
        .map_err(|_| Error::Invalid)??;
        if let Some(url) = &policy.review_url {
            app.review(url, &mut file).await?
        }
        (Some(file), None, hash)
    } else {
        (None, Some(body), Vec::new())
    };
    let job = if let Some(id) = retry {
        let (saved, reply) = app.db.lookup(id, recipient, Some((key, digest))).await?;
        if saved.operation != operation || saved.version != version {
            return Err(Error::Invalid);
        }
        if let Some(reply) = reply {
            return Ok(reply);
        }
        saved
    } else {
        let fresh = Job {
            id: Uuid::new_v4(),
            operation,
            version,
            expires: now() + policy.ttl_seconds.unwrap_or(TTL),
        };
        app.db.claim(&fresh, recipient, key, digest).await?;
        fresh
    };
    let sent = match (&mut batch, stream) {
        (Some(file), _) if retry.is_some() => match app.exchange(&job, None).await {
            Err(Error::Missing) => app.upload(&job, file).await,
            other => other,
        },
        (Some(file), _) => app.upload(&job, file).await,
        (_, Some(body)) => {
            let (writer, reader) = tokio::io::duplex(MAX_LINE);
            let request = reqwest::Body::wrap_stream(ReaderStream::with_capacity(reader, MAX_LINE));
            let produce = async {
                timeout(
                    Duration::from_secs(55),
                    pump(
                        body,
                        single,
                        policy,
                        BufWriter::with_capacity(16384, writer),
                    ),
                )
                .await
                .map_err(|_| Error::Invalid)?
            };
            tokio::try_join!(produce, app.exchange(&job, Some(request))).map(|(_, reply)| reply)
        }
        _ => unreachable!(),
    };
    // Foreign sends 429 before claiming the job. A rejected first independent
    // attempt cannot have started the worker and has no retryable spool.
    // Do not release the key on a 429 from a later status poll.
    if batch.is_none() && matches!(sent, Err(Error::Peer(_, "peer_busy" | "peer_storage"))) {
        app.db.release(job.id).await?;
        return match sent {
            Err(Error::Peer(_, "peer_busy")) => Err(Error::Busy),
            _ => Err(Error::Quota),
        };
    }
    // Never replay an independent stream. A validated spool can be re-sent
    // once after the peer confirms absence, with identical ID and bytes.
    let outcome = match sent {
        Err(Error::Transport) => match app.exchange(&job, None).await {
            Err(Error::Missing) => match batch.as_mut() {
                Some(file) => app.upload(&job, file).await,
                None => Err(Error::Missing),
            },
            other => other,
        },
        other => other,
    };
    match outcome {
        Ok(reply) => app.db.finish(&job, reply).await,
        Err(Error::Transport | Error::Missing) => Ok(job.reply(Outcome::Pending {})),
        Err(e @ (Error::Invalid | Error::Denied | Error::Large | Error::Source))
            if batch.is_none() =>
        {
            app.db.release(job.id).await?;
            Err(e)
        }
        Err(Error::InvalidReply) => Err(Error::Peer(job.id, "invalid_reply")),
        Err(e) => Err(e),
    }
}
