use crate::{
    AppResult,
    config::{Config, valid_name},
    input::assemble,
    protocol::*,
    store::Store,
    transport,
};
use axum::{
    Router,
    body::Body,
    extract::{Path, State},
    routing::{get, put},
};
use serde::Deserialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;

struct App {
    db: Store,
    handlers: HashMap<(String, u32), (reqwest::Url, bool)>,
    client: reqwest::Client,
    slots: Arc<Semaphore>,
}

pub async fn serve(config: Config, db: Store) -> AppResult<()> {
    let f = config.foreign.as_ref().ok_or("missing foreign")?;
    let mut handlers = HashMap::new();
    for h in &f.handlers {
        let url = reqwest::Url::parse(&h.url)?;
        if !valid_name(&h.operation)
            || h.version == 0
            || url.scheme() != "http"
            || !matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || handlers
                .insert((h.operation.clone(), h.version), (url, h.idempotent))
                .is_some()
        {
            return Err("invalid or duplicate handler".into());
        }
    }
    let app = Arc::new(App {
        db,
        handlers,
        slots: Arc::new(Semaphore::new(CONCURRENCY)),
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(45))
            .build()?,
    });
    // Snapshot the list before accepting traffic. A new job must never be
    // mistaken for a job interrupted by a previous process.
    let interrupted = app
        .db
        .interrupted()
        .await
        .map_err(|_| "cannot read recovery queue")?;
    let startup = app.clone();
    tokio::spawn(async move {
        for id in interrupted {
            if recover(&startup, id).await.is_err() {
                eprintln!("recovery failed")
            }
        }
    });
    let router = Router::new()
        .route("/healthz", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/jobs/{id}/{op}/{version}/{expires}", put(execute))
        .route("/v1/jobs/{id}", get(status))
        .with_state(app);
    transport::serve(&config, &f.ru_cert, router).await
}

async fn health(State(app): State<Arc<App>>) -> Result<&'static str> {
    app.db.ready().await?;
    Ok("ok")
}

async fn metrics(State(app): State<Arc<App>>) -> Result<String> {
    let mut report = app.db.metrics().await?;
    report.push_str(&format!(
        "gate_slots_free {}\n",
        app.slots.available_permits()
    ));
    Ok(report)
}

async fn recover(app: &App, id: Uuid) -> Result<()> {
    let _slot = app.slots.acquire().await.map_err(|_| Error::Internal)?;
    let (job, existing) = app.db.get(id, String::new()).await?;
    if existing.is_some() {
        return Ok(());
    }
    let result = match app.handlers.get(&(job.operation.clone(), job.version)) {
        Some((url, true)) => match app.db.payload(id).await? {
            Some(rows) if job.expires > now() => {
                invoke(&app.client, url.clone(), &job, rows.into())
                    .await
                    .unwrap_or(Outcome::Interrupted {})
            }
            _ => Outcome::Interrupted {},
        },
        _ => Outcome::Interrupted {},
    };
    app.db.finish(&job, job.reply(result)).await?;
    Ok(())
}

async fn status(State(app): State<Arc<App>>, Path(id): Path<Uuid>) -> Result<Reply> {
    let _permit = app.slots.try_acquire().map_err(|_| Error::Busy)?;
    lookup(&app, id).await
}

async fn lookup(app: &App, id: Uuid) -> Result<Reply> {
    let (job, reply) = app.db.get(id, String::new()).await?;
    Ok(reply.unwrap_or_else(|| job.reply(Outcome::Pending {})))
}

async fn execute(
    State(app): State<Arc<App>>,
    Path((id, operation, version, expires)): Path<(Uuid, String, u32, u64)>,
    body: Body,
) -> Result<Reply> {
    let permit = app
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Busy)?;
    if expires <= now() || expires > now() + MAX_TTL + 60 || id.get_version_num() != 4 {
        return Err(Error::Invalid);
    }
    let (url, replay) = app
        .handlers
        .get(&(operation.clone(), version))
        .ok_or(Error::Denied)?
        .clone();
    let job = Job {
        id,
        operation,
        version,
        expires,
    };
    app.db.ready().await?;
    let rows: bytes::Bytes = timeout(Duration::from_secs(60), assemble(body))
        .await
        .map_err(|_| Error::Invalid)??
        .into();
    let digest = Sha256::digest(&rows).to_vec();
    // Detach before the transaction so a client disconnect cannot strand a claim.
    tokio::spawn(async move {
        let _permit = permit;
        if !app
            .db
            .reserve(
                &job,
                String::new(),
                id.to_string(),
                digest,
                replay.then(|| rows.clone()),
            )
            .await?
        {
            return lookup(&app, id).await;
        }
        let outcome = invoke(&app.client, url, &job, rows)
            .await
            .unwrap_or_else(|e| {
                if matches!(e, Error::Transport) {
                    Outcome::Interrupted {}
                } else {
                    Outcome::Error {}
                }
            });
        app.db.finish(&job, job.reply(outcome)).await
    })
    .await
    .map_err(|_| Error::Internal)?
}

async fn invoke(
    client: &reqwest::Client,
    url: reqwest::Url,
    job: &Job,
    rows: bytes::Bytes,
) -> Result<Outcome> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Handled {
        result: Box<RawValue>,
    }
    let mut data = format!(
        "{{\"operation_id\":\"{}\",\"operation\":\"{}\",\"version\":{},\"rows\":[",
        job.id, job.operation, job.version
    )
    .into_bytes();
    data.extend_from_slice(&rows);
    drop(rows);
    data.extend_from_slice(b"]}");
    let response = client
        .post(url)
        .header("content-type", "application/json")
        .body(data)
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                Error::InvalidReply
            } else {
                Error::Transport
            }
        })?;
    if response.status() != 200 {
        return Err(Error::InvalidReply);
    }
    let bytes = read_response(response, MAX_RESULT).await?;
    let handled: Handled = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidReply)?;
    Ok(Outcome::Ok {
        result: handled.result,
    })
}
