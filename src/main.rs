mod access;
mod config;
mod foreign;
mod input;
mod protocol;
mod ru;
mod source;
mod store;
mod transport;

type AppResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::main(worker_threads = 2)]
async fn main() -> AppResult<()> {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| "TLS provider initialization failed")?;
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 5 && args[1] == "preview" {
        let config: config::Config = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        let version = args[4].parse::<u32>()?;
        let policy = config
            .ru
            .ok_or("RU config required")?
            .policies
            .into_iter()
            .find(|p| p.operation == args[3] && p.version == version && p.valid() && p.allow_export)
            .ok_or("no enabled policy")?;
        let input =
            axum::body::Body::from_stream(tokio_util::io::ReaderStream::new(tokio::io::stdin()));
        let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
        input::pump(input, false, &policy, tokio::io::BufWriter::new(&mut file))
            .await
            .map_err(|_| "input rejected")?;
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let len = file.stream_position().await?;
        file.rewind().await?;
        tokio::io::copy(&mut file.take(len - 5), &mut tokio::io::stdout()).await?;
        return Ok(());
    }
    if args.len() != 3 {
        return Err("usage: gate152 ru|foreign config.json".into());
    }
    let config: config::Config = serde_json::from_slice(&std::fs::read(&args[2])?)?;
    let mode = args[1].as_str();
    if !matches!(
        (mode, config.ru.is_some(), config.foreign.is_some()),
        ("ru", true, false) | ("foreign", false, true)
    ) {
        return Err("config must contain exactly the selected mode".into());
    }
    let db = store::Store::open(
        &config.database,
        config.database_key_file.as_deref(),
        config.database_mib.unwrap_or(1024),
        config.reserve_mib.unwrap_or(64),
    )
    .map_err(|_| "cannot open database: check key, quota, path and exclusive ownership")?;
    let cleanup = db.clone();
    tokio::spawn(async move {
        loop {
            if cleanup.prune().await.is_err() {
                eprintln!("job cleanup failed")
            }
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });
    match mode {
        "ru" => ru::serve(config, db).await,
        _ => foreign::serve(config, db).await,
    }
}
