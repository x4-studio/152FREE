use crate::protocol::*;
use rusqlite::{Connection, OptionalExtension, params};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Clone)]
pub struct Store(
    Arc<Mutex<Connection>>,
    Arc<std::fs::File>,
    Arc<std::path::PathBuf>,
    u64,
);

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
            Error::Quota
        } else {
            Error::Internal
        }
    }
}

fn page_size(db: &Connection) -> Result<u64> {
    // SQLCipher reports its page size as text, SQLite as an integer.
    let value: rusqlite::types::Value = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let size = match value {
        rusqlite::types::Value::Text(s) => s.parse::<u64>().ok(),
        rusqlite::types::Value::Integer(n) => u64::try_from(n).ok(),
        _ => None,
    };
    size.filter(|n| *n > 0).ok_or(Error::Internal)
}

impl Store {
    pub fn open(path: &str, key: Option<&str>, mib: u32, reserve: u32) -> Result<Self> {
        if !(4..=1048576).contains(&mib) {
            return Err(Error::Invalid);
        }
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(format!("{path}.lock"))
            .map_err(|_| Error::Internal)?;
        fs2::FileExt::try_lock_exclusive(&lock).map_err(|_| Error::Busy)?;
        let db = Connection::open(path)?;
        if let Some(key) = key {
            let secret = std::fs::read_to_string(key).map_err(|_| Error::Internal)?;
            let secret = secret.trim();
            if secret.len() != 64 || !secret.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Invalid);
            }
            db.execute_batch(&format!("PRAGMA key = \"x'{secret}'\";"))?;
            db.query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0))?;
        }
        let page_size = page_size(&db)?;
        let pages = u64::from(mib) * 1048576 / page_size;
        let actual: u64 =
            db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))?;
        if actual > pages {
            return Err(Error::Quota);
        }
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            PRAGMA foreign_keys=ON;
            PRAGMA secure_delete=ON;
            PRAGMA temp_store=MEMORY;
            PRAGMA journal_size_limit=8388608;
            PRAGMA wal_autocheckpoint=256;
            CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, operation TEXT NOT NULL, version INTEGER NOT NULL,
                expires INTEGER NOT NULL, recipient TEXT NOT NULL, request_key TEXT NOT NULL,
                fingerprint BLOB NOT NULL, reply BLOB, UNIQUE(recipient, request_key)
            );
            CREATE INDEX IF NOT EXISTS expiry ON jobs(expires);
            CREATE TABLE IF NOT EXISTS replay (
                id TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
                payload BLOB NOT NULL
            );",
        )?;
        Ok(Self(
            Arc::new(Mutex::new(db)),
            Arc::new(lock),
            Arc::new(path.into()),
            u64::from(reserve) * 1048576,
        ))
    }

    pub async fn ready(&self) -> Result<()> {
        let path = self.2.clone();
        let reserve = self.3;
        self.run(move |db| {
            if fs2::available_space(path.as_path()).map_err(|_| Error::Internal)? < reserve {
                return Err(Error::Quota);
            }
            let pages: u64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let free: u64 = db.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            let max: u64 = db.query_row("PRAGMA max_page_count", [], |r| r.get(0))?;
            if pages - free >= max {
                return Err(Error::Quota);
            }
            Ok(())
        })
        .await
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.0.clone();
        let lock = self.1.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            let mut guard = db.lock().map_err(|_| Error::Internal)?;
            f(&mut guard)
        })
        .await
        .map_err(|_| Error::Internal)?
    }

    pub async fn prune(&self) -> Result<()> {
        self.run(|db| {
            db.execute("DELETE FROM jobs WHERE expires<=?1", [now()])?;
            Ok(())
        })
        .await
    }

    pub async fn metrics(&self) -> Result<String> {
        self.run(|db| {
            let (total, waiting): (u64, u64) = db.query_row(
                "SELECT count(*),count(*)-count(reply) FROM jobs WHERE expires>?1",
                [now()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let pages: u64 = db.query_row("PRAGMA page_count", [], |row| row.get(0))?;
            let page = page_size(db)?;
            Ok(format!(
                "gate_jobs {total}\ngate_pending {waiting}\ngate_db_bytes {}\n",
                pages * page
            ))
        })
        .await
    }

    // Only the transaction that creates the foreign row may start the handler.
    pub async fn claim(
        &self,
        job: &Job,
        recipient: String,
        key: String,
        hash: Vec<u8>,
    ) -> Result<bool> {
        self.reserve(job, recipient, key, hash, None).await
    }
    pub async fn reserve(
        &self,
        job: &Job,
        recipient: String,
        key: String,
        hash: Vec<u8>,
        payload: Option<bytes::Bytes>,
    ) -> Result<bool> {
        let j = job.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            if j.expires <= now() {
                return Err(Error::Missing);
            }
            tx.execute(
                "DELETE FROM jobs WHERE recipient=?1 AND request_key=?2 AND expires<=?3",
                params![recipient, key, now()],
            )?;
            let created = tx.execute(
                "INSERT INTO jobs(id,operation,version,expires,recipient,request_key,fingerprint)
                 VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(recipient, request_key) DO NOTHING",
                params![
                    j.id.to_string(),
                    j.operation,
                    j.version,
                    j.expires,
                    recipient,
                    key,
                    hash
                ],
            )? > 0;
            if !created {
                let (id, op, v, expires, saved): (String, String, u32, u64, Vec<u8>) = tx
                    .query_row(
                        "SELECT id,operation,version,expires,fingerprint FROM jobs
                     WHERE recipient=?1 AND request_key=?2",
                        params![recipient, key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )?;
                let id = Uuid::parse_str(&id).map_err(|_| Error::Internal)?;
                if !recipient.is_empty() {
                    return Err(Error::Duplicate(id));
                }
                if id != j.id
                    || op != j.operation
                    || v != j.version
                    || expires != j.expires
                    || saved != hash
                {
                    return Err(Error::Invalid);
                }
            }
            if created && let Some(data) = payload {
                tx.execute(
                    "INSERT INTO replay(id,payload) VALUES(?1,?2)",
                    params![j.id.to_string(), &data[..]],
                )?;
            }
            tx.commit()?;
            Ok(created)
        })
        .await
    }

    // Called only for a local rejection before the commit frame exists.
    pub async fn release(&self, id: Uuid) -> Result<()> {
        self.run(move |db| {
            db.execute(
                "DELETE FROM jobs WHERE id=?1 AND recipient<>'' AND reply IS NULL",
                [id.to_string()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn interrupted(&self) -> Result<Vec<Uuid>> {
        self.run(|db| {
            let mut query = db.prepare(
                "SELECT id FROM jobs WHERE recipient='' AND reply IS NULL AND expires>?1",
            )?;
            query
                .query_map([now()], |r| r.get::<_, String>(0))?
                .map(|s| Uuid::parse_str(&s?).map_err(|_| Error::Internal))
                .collect()
        })
        .await
    }

    pub async fn payload(&self, id: Uuid) -> Result<Option<Vec<u8>>> {
        self.run(move |db| {
            Ok(db
                .query_row(
                    "SELECT payload FROM replay WHERE id=?1",
                    [id.to_string()],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await
    }

    pub async fn get(&self, id: Uuid, recipient: String) -> Result<(Job, Option<Reply>)> {
        self.lookup(id, recipient, None).await
    }

    pub async fn check_source_key(
        &self,
        recipient: String,
        key: String,
        retry: Option<Uuid>,
        operation: String,
        version: u32,
    ) -> Result<()> {
        self.run(move |db| {
            let existing = db
                .query_row(
                    "SELECT id,operation,version FROM jobs
                 WHERE recipient=?1 AND request_key=?2 AND expires>?3",
                    params![recipient, key, now()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, u32>(2)?,
                        ))
                    },
                )
                .optional()?;
            match (existing, retry) {
                (Some((id, _, _)), None) => Err(Error::Duplicate(
                    Uuid::parse_str(&id).map_err(|_| Error::Internal)?,
                )),
                (Some((id, op, v)), Some(expected))
                    if id == expected.to_string() && op == operation && v == version =>
                {
                    Ok(())
                }
                (None, None) => Ok(()),
                _ => Err(Error::Missing),
            }
        })
        .await
    }

    pub async fn lookup(
        &self,
        id: Uuid,
        recipient: String,
        retry: Option<(String, Vec<u8>)>,
    ) -> Result<(Job, Option<Reply>)> {
        self.run(move |db| {
            let (j, raw, key, hash) = db
                .query_row(
                    "SELECT operation,version,expires,reply,request_key,fingerprint
                 FROM jobs WHERE id=?1 AND recipient=?2 AND expires>?3",
                    params![id.to_string(), recipient, now()],
                    |r| {
                        Ok((
                            Job {
                                id,
                                operation: r.get(0)?,
                                version: r.get(1)?,
                                expires: r.get(2)?,
                            },
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(Error::Missing)?;
            if retry.is_some_and(|(k, h)| k != key || h != hash) {
                return Err(Error::Invalid);
            }
            let reply = raw.map(|data| j.validate(&data)).transpose()?;
            Ok((j, reply))
        })
        .await
    }

    pub async fn finish(&self, j: &Job, reply: Reply) -> Result<Reply> {
        if matches!(reply.outcome, Outcome::Pending {}) {
            return Ok(reply);
        }
        let j = j.clone();
        self.run(move |db| {
            let data = serde_json::to_vec(&reply).map_err(|_| Error::Internal)?;
            let tx = db.transaction()?;
            tx.execute("DELETE FROM replay WHERE id=?1", [j.id.to_string()])?;
            let changed = tx.execute(
                "UPDATE jobs SET reply=?1 WHERE id=?2 AND operation=?3
                 AND version=?4 AND expires>?5 AND reply IS NULL",
                params![data, j.id.to_string(), j.operation, j.version, now()],
            )?;
            tx.commit()?;
            if changed == 0 {
                let previous: Vec<u8> = db
                    .query_row(
                        "SELECT reply FROM jobs WHERE id=?1 AND expires>?2",
                        params![j.id.to_string(), now()],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(Error::Missing)?;
                return j.validate(&previous);
            }
            Ok(reply)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::value::RawValue;
    #[test]
    fn encrypted_storage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jobs.sqlite");
        let key = dir.path().join("key");
        std::fs::write(&key, "a".repeat(64)).unwrap();
        let open = || Store::open(path.to_str().unwrap(), key.to_str(), 32, 0);
        drop(open().unwrap());
        assert!(!std::fs::read(&path).unwrap().starts_with(b"SQLite format"));
        drop(open().unwrap());
        std::fs::write(key.as_path(), "b".repeat(64)).unwrap();
        assert!(open().is_err());
    }
    #[tokio::test]
    async fn durable_claim_and_single_completion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jobs.db");
        let open = || Store::open(path.to_str().unwrap(), None, 64, 0).unwrap();
        let job = Job {
            id: Uuid::new_v4(),
            operation: "x".into(),
            version: 1,
            expires: now() + 30,
        };
        let claim = |db: Store, job: Job, h| async move {
            db.claim(&job, String::new(), job.id.to_string(), vec![h])
                .await
        };
        assert!(claim(open(), job.clone(), 1).await.unwrap());
        assert!(!claim(open(), job.clone(), 1).await.unwrap());
        assert!(claim(open(), job.clone(), 2).await.is_err());
        open()
            .finish(&job, job.reply(Outcome::Error {}))
            .await
            .unwrap();
        let cached = open()
            .finish(
                &job,
                job.reply(Outcome::Ok {
                    result: RawValue::from_string("0".into()).unwrap(),
                }),
            )
            .await
            .unwrap();
        assert!(matches!(cached.outcome, Outcome::Error {}));
        assert!(open().get(job.id, "other".into()).await.is_err())
    }
}
