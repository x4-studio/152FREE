use crate::{
    config::{Kind, Policy},
    protocol::*,
};
use axum::body::Body;
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt, pin_mut};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

// Bound incomplete lines even if a sender never supplies a delimiter.
fn lines(body: Body, single: bool, read_error: Error) -> impl Stream<Item = Result<Bytes>> {
    async_stream::try_stream! {
        let mut input = body.into_data_stream();
        let mut total = 0;
        let mut partial = BytesMut::new();
        while let Some(chunk) = input.next().await {
            let chunk = chunk.map_err(|_| read_error.clone())?;
            total += chunk.len();
            if total > MAX_INPUT { Err(Error::Large)? }
            for piece in chunk.split_inclusive(|b| !single && *b == b'\n') {
                if partial.len() + piece.len() > MAX_LINE { Err(Error::Large)? }
                let complete = !single && piece.ends_with(b"\n");
                if complete && partial.is_empty() {
                    yield chunk.slice_ref(piece);
                } else {
                    partial.extend_from_slice(piece);
                    if complete { yield partial.split().freeze() }
                }
            }
        }
        if !partial.is_empty() { yield partial.freeze() }
    }
}

struct Row(Map<String, Value>);
impl<'de> Deserialize<'de> for Row {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Row;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> std::result::Result<Row, A::Error> {
                let mut row = Map::new();
                while let Some((key, value)) = entries.next_entry::<String, Value>()? {
                    if row.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate"));
                    }
                }
                Ok(Row(row))
            }
        }
        d.deserialize_map(Object)
    }
}

fn project(line: &[u8], policy: &Policy, bytes: &mut Vec<u8>) -> Result<()> {
    if !policy.allow_export {
        return Err(Error::Denied);
    }
    let Row(mut row) = serde_json::from_slice(line).map_err(|_| Error::Invalid)?;
    if policy
        .require_true
        .as_ref()
        .is_some_and(|k| row.get(k) != Some(&Value::Bool(true)))
    {
        return Err(Error::Denied);
    }
    for (name, kind) in &policy.fields {
        let v = row.get(name).ok_or(Error::Invalid)?;
        if !match kind {
            Kind::Integer => v.is_i64() || v.is_u64(),
            Kind::Boolean => v.is_boolean(),
            Kind::Number => v.is_number(),
            Kind::String => v.is_string(),
        } {
            return Err(Error::Invalid);
        }
        if policy
            .constraints
            .get(name)
            .is_some_and(|rule| !rule.permits(v))
        {
            return Err(Error::Denied);
        }
    }
    row.retain(|name, _| policy.fields.contains_key(name));
    bytes.clear();
    serde_json::to_writer(&mut *bytes, &row).map_err(|_| Error::Invalid)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_LINE {
        return Err(Error::Large);
    }
    Ok(())
}

// Only this function can write the commit marker. A truncated stream, including
// a clean EOF after an invalid final record, cannot become an executable job.
pub async fn pump(
    body: Body,
    single: bool,
    policy: &Policy,
    mut writer: impl AsyncWrite + Unpin,
) -> Result<Vec<u8>> {
    let mut digest = (policy.admission == crate::config::Admission::Batch).then(Sha256::new);
    let source = lines(
        body,
        single,
        if policy.source.is_some() {
            Error::Source
        } else {
            Error::Invalid
        },
    );
    pin_mut!(source);
    let mut count = 0;
    let mut total = 0;
    let mut record = Vec::new();
    while let Some(line) = source.next().await {
        let line = line?;
        count += 1;
        if count > policy.max_rows {
            return Err(Error::Large);
        }
        project(&line, policy, &mut record)?;
        if let Some(h) = &mut digest {
            h.update(&record)
        }
        total += record.len();
        if total > MAX_INPUT - 5 {
            return Err(Error::Large);
        }
        writer
            .write_all(&record)
            .await
            .map_err(|_| Error::Transport)?;
    }
    if count < policy.min_rows {
        return Err(Error::Denied);
    }
    writer
        .write_all(b"null\n")
        .await
        .map_err(|_| Error::Transport)?;
    writer.flush().await.map_err(|_| Error::Transport)?;
    Ok(digest.map(|h| h.finalize().to_vec()).unwrap_or_default())
}

pub async fn assemble(body: Body) -> Result<Vec<u8>> {
    let source = lines(body, false, Error::Invalid);
    pin_mut!(source);
    let mut output = Vec::new();
    let mut done = false;
    let mut count = 0;
    while let Some(line) = source.next().await {
        let line = line?;
        if done {
            return Err(Error::Invalid);
        }
        if line == b"null\n"[..] {
            done = true;
            continue;
        }
        count += 1;
        if count > 1_000_000 {
            return Err(Error::Large);
        }
        let Row(row) = serde_json::from_slice(&line).map_err(|_| Error::Invalid)?;
        if row.is_empty()
            || row
                .values()
                .any(|v| v.is_array() || v.is_object() || v.is_null())
        {
            return Err(Error::Invalid);
        }
        if !output.is_empty() {
            output.push(b',')
        }
        output.extend_from_slice(&line)
    }
    if !done || output.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        serde_json::from_str(r#"{"operation":"sum","version":1,"fields":{"x":"integer"},"require_true":"safe","admission":"batch","min_rows":1,"max_rows":2}"#).unwrap()
    }
    #[tokio::test]
    async fn filters_across_boundaries() {
        let mut p = policy();
        let row = br#"{"x":3,"private":"local","safe":true}"#;
        assert!(matches!(
            project(row, &p, &mut Vec::new()),
            Err(Error::Denied)
        ));
        p.allow_export = true;
        for bad in [
            r#"{"x":{"secret":1},"safe":true}"#,
            r#"{"x":4,"safe":false}"#,
            r#"{"x":2,"x":1,"safe":true}"#,
            r#"{}"#,
        ] {
            assert!(project(bad.as_bytes(), &p, &mut Vec::new()).is_err())
        }
        let stream = futures_util::stream::iter(
            row.iter()
                .map(|b| Ok::<_, std::io::Error>(Bytes::from(vec![*b]))),
        );
        let mut out = Vec::new();
        pump(Body::from_stream(stream), false, &p, &mut out)
            .await
            .unwrap();
        assert_eq!(out, b"{\"x\":3}\nnull\n");
        assert!(assemble(Body::from(out)).await.is_ok());
        assert!(assemble(Body::from("{\"x\":3}\n")).await.is_err());
        assert!(assemble(Body::from("{\"x\":3}\nnull\n{}")).await.is_err());
        assert!(matches!(
            pump(Body::from(vec![b'x'; MAX_LINE + 1]), false, &p, Vec::new()).await,
            Err(Error::Large)
        ))
    }
    #[tokio::test]
    async fn stalled_writer_stops_input() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let mut p = policy();
        p.allow_export = true;
        p.max_rows = 100;
        let reads = Arc::new(AtomicUsize::new(0));
        let n = reads.clone();
        let stream = futures_util::stream::iter((0..100).map(move |_| {
            n.fetch_add(1, Ordering::Relaxed);
            Ok::<_, std::io::Error>(Bytes::from_static(b"{\"x\":1,\"safe\":true}\n"))
        }));
        let (writer, _reader) = tokio::io::duplex(16);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                pump(Body::from_stream(stream), false, &p, writer)
            )
            .await
            .is_err()
        );
        assert!(reads.load(Ordering::Relaxed) <= 3)
    }
}
