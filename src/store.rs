use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CachedEntry {
    pub cache_key: String,
    pub raw_answer: Vec<u8>,
    pub fetched_at_ms: i64,
    pub expires_at_ms: i64,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub ts_ms: i64,
    pub listener: String,
    pub transport: String,
    pub qname: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub qclass: u16,
    pub cache_key: String,
    pub rcode: u16,
    pub served_from: String,
    pub upstream: Option<String>,
    pub latency_ms: i64,
}

#[derive(Debug, Clone)]
pub struct UpstreamAnswerLog {
    pub cache_key: String,
    pub upstream: String,
    pub ts_ms: i64,
    pub success: bool,
    pub rcode: Option<u16>,
    pub answer_fingerprint: Option<String>,
    pub raw_answer: Vec<u8>,
    pub latency_ms: i64,
}

#[derive(Debug, Clone)]
pub struct CacheRecordRow {
    pub section: String,
    pub rr_name: String,
    pub rr_type: u16,
    pub rr_class: u16,
    pub ttl_seconds: u32,
    pub expires_at_ms: i64,
    pub rdata: String,
    pub rr_wire: Vec<u8>,
    pub fetched_at_ms: i64,
}

impl Store {
    pub async fn open(path: &str) -> Result<Self> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = Path::new(&path).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).ok();
            }
            let conn = Connection::open(&path).with_context(|| format!("open SQLite {path}"))?;
            conn.pragma_update(None, "journal_mode", "WAL").ok();
            conn.pragma_update(None, "synchronous", "NORMAL").ok();
            conn.pragma_update(None, "foreign_keys", "ON").ok();
            conn.pragma_update(None, "busy_timeout", 5000).ok();
            conn.pragma_update(None, "cache_size", -2000).ok();
            conn.execute_batch(SCHEMA).context("create SQLite schema")?;
            Ok(Store {
                inner: Arc::new(Mutex::new(conn)),
            })
        })
        .await
        .context("spawn SQLite open")?
    }

    pub async fn cache_get(&self, cache_key: &str) -> Result<Option<CachedEntry>> {
        let this = self.clone();
        let cache_key = cache_key.to_owned();
        tokio::task::spawn_blocking(move || {
            let conn = this.inner.lock().unwrap();
            let row = conn.query_row(
                "SELECT cache_key, raw_answer, fetched_at_ms, expires_at_ms, status FROM cache WHERE cache_key=?1",
                params![cache_key],
                |r| Ok(CachedEntry { cache_key: r.get(0)?, raw_answer: r.get(1)?, fetched_at_ms: r.get(2)?, expires_at_ms: r.get(3)?, status: r.get(4)? }),
            ).optional()?;
            Ok(row)
        }).await.context("spawn cache_get")?
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn cache_put(
        &self,
        cache_key: &str,
        qname: &str,
        qtype: u16,
        qclass: u16,
        rcode: u16,
        raw_answer: &[u8],
        answer_fingerprint: &str,
        fetched_at_ms: i64,
        expires_at_ms: i64,
        ttl_min_seconds: u32,
        source_upstream: Option<&str>,
        records: Vec<CacheRecordRow>,
    ) -> Result<()> {
        let this = self.clone();
        let cache_key = cache_key.to_owned();
        let qname = qname.to_owned();
        let raw_answer = raw_answer.to_owned();
        let answer_fingerprint = answer_fingerprint.to_owned();
        let source_upstream = source_upstream.map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut conn = this.inner.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute(
                r#"INSERT INTO cache
                (cache_key,qname,qtype,qclass,rcode,raw_answer,answer_fingerprint,fetched_at_ms,created_at_ms,updated_at_ms,last_query_at_ms,query_count,hot_count,status,source_upstream,ttl_min_seconds,expires_at_ms)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?9,0,0,'active',?10,?11,?12)
                ON CONFLICT(cache_key) DO UPDATE SET
                  qname=excluded.qname,qtype=excluded.qtype,qclass=excluded.qclass,rcode=excluded.rcode,raw_answer=excluded.raw_answer,
                  answer_fingerprint=excluded.answer_fingerprint,fetched_at_ms=excluded.fetched_at_ms,updated_at_ms=excluded.updated_at_ms,
                  last_query_at_ms=last_query_at_ms,status='active',source_upstream=excluded.source_upstream,
                  ttl_min_seconds=excluded.ttl_min_seconds,expires_at_ms=excluded.expires_at_ms"#,
                params![cache_key, qname, qtype, qclass, rcode, raw_answer, answer_fingerprint, fetched_at_ms, fetched_at_ms, source_upstream, ttl_min_seconds, expires_at_ms],
            )?;
            tx.execute("DELETE FROM cache_records WHERE cache_key=?1", params![cache_key])?;
            for rec in records {
                tx.execute(
                    "INSERT INTO cache_records(cache_key,section,rr_name,rr_type,rr_class,ttl_seconds,expires_at_ms,rdata,rr_wire,fetched_at_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![cache_key, rec.section, rec.rr_name, rec.rr_type, rec.rr_class, rec.ttl_seconds, rec.expires_at_ms, rec.rdata, rec.rr_wire, rec.fetched_at_ms],
                )?;
            }
            tx.commit()?;
            metrics::counter!("doh_to_dns_sqlite_writes_total", "op"=>"cache_put").increment(1);
            Ok(())
        }).await.context("spawn cache_put")?
    }

    pub async fn cache_touch(&self, cache_key: &str) -> Result<()> {
        let this = self.clone();
        let cache_key = cache_key.to_owned();
        let now = now_ms();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = this.inner.lock().unwrap();
            conn.execute("UPDATE cache SET last_query_at_ms=?2, query_count=query_count+1 WHERE cache_key=?1", params![cache_key, now])?;
            Ok(())
        }).await.context("spawn cache_touch")?
    }

    pub async fn log_query(&self, entry: QueryLogEntry) -> Result<()> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = this.inner.lock().unwrap();
            conn.execute(
                "INSERT INTO queries(ts_ms,listener,transport,qname,qtype,qtype_name,qclass,cache_key,rcode,served_from,upstream,latency_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![entry.ts_ms, entry.listener, entry.transport, entry.qname, entry.qtype, entry.qtype_name, entry.qclass, entry.cache_key, entry.rcode, entry.served_from, entry.upstream, entry.latency_ms],
            )?;
            metrics::counter!("doh_to_dns_queries_logged_total").increment(1);
            Ok(())
        }).await.context("spawn log_query")?
    }

    pub async fn log_upstream_answer(&self, entry: UpstreamAnswerLog) -> Result<()> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = this.inner.lock().unwrap();
            conn.execute(
                "INSERT INTO upstream_answers(cache_key,upstream,ts_ms,success,rcode,answer_fingerprint,raw_answer,latency_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![entry.cache_key, entry.upstream, entry.ts_ms, entry.success as i32, entry.rcode, entry.answer_fingerprint, entry.raw_answer, entry.latency_ms],
            )?;
            Ok(())
        }).await.context("spawn log_upstream_answer")?
    }

    pub async fn log_upstream_event(
        &self,
        upstream: &str,
        event: &str,
        detail: Option<&str>,
    ) -> Result<()> {
        let this = self.clone();
        let upstream = upstream.to_owned();
        let event = event.to_owned();
        let detail = detail.map(str::to_owned);
        let ts = now_ms();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = this.inner.lock().unwrap();
            conn.execute(
                "INSERT INTO upstream_events(ts_ms,upstream,event,detail) VALUES (?1,?2,?3,?4)",
                params![ts, upstream, event, detail],
            )?;
            Ok(())
        })
        .await
        .context("spawn log_upstream_event")?
    }

    pub async fn hot_count(&self, cache_key: &str, window_seconds: u64) -> Result<u64> {
        let this = self.clone();
        let cache_key = cache_key.to_owned();
        let cutoff = now_ms() - (window_seconds as i64 * 1000);
        tokio::task::spawn_blocking(move || -> Result<u64> {
            let conn = this.inner.lock().unwrap();
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries WHERE cache_key=?1 AND ts_ms>=?2",
                params![cache_key, cutoff],
                |r| r.get(0),
            )?;
            Ok(count.max(0) as u64)
        })
        .await
        .context("spawn hot_count")?
    }

    pub async fn refresh_candidates(
        &self,
        refresh_window_ms: i64,
        now: i64,
    ) -> Result<Vec<String>> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
            let conn=this.inner.lock().unwrap();
            let mut stmt=conn.prepare("SELECT cache_key FROM cache WHERE status='active' AND expires_at_ms>?1 AND expires_at_ms-?1<=?2 ORDER BY expires_at_ms ASC LIMIT 1000")?;
            let rows=stmt.query_map(params![now,refresh_window_ms], |r|r.get::<_,String>(0))?;
            let mut out=Vec::new(); for row in rows { out.push(row?); }
            Ok(out)
        }).await.context("spawn refresh_candidates")?
    }

    pub async fn mark_archived(&self, cache_key: &str) -> Result<()> {
        let this = self.clone();
        let cache_key = cache_key.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let conn = this.inner.lock().unwrap();
            conn.execute(
                "UPDATE cache SET status='archived' WHERE cache_key=?1",
                params![cache_key],
            )?;
            Ok(())
        })
        .await
        .context("spawn mark_archived")?
    }

    pub async fn cleanup_idle(&self, idle_ms: i64, now: i64) -> Result<usize> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let conn = this.inner.lock().unwrap();
            let n = conn.execute(
                "DELETE FROM cache WHERE last_query_at_ms < ?1",
                params![now - idle_ms],
            )?;
            metrics::counter!("doh_to_dns_cache_deleted_total").increment(n as u64);
            Ok(n)
        })
        .await
        .context("spawn cleanup_idle")?
    }

    pub async fn enforce_max_entries(&self, max_entries: usize) -> Result<usize> {
        let this = self.clone();
        tokio::task::spawn_blocking(move||->Result<usize>{
            let conn=this.inner.lock().unwrap();
            let n=conn.execute("DELETE FROM cache WHERE cache_key IN (SELECT cache_key FROM cache ORDER BY last_query_at_ms ASC LIMIT MAX(0,(SELECT COUNT(*) FROM cache)-?1))",params![max_entries as i64])?;
            Ok(n)
        }).await.context("spawn enforce_max_entries")?
    }

    pub async fn purge_old_queries(&self, retention_seconds: u64, now: i64) -> Result<usize> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let conn = this.inner.lock().unwrap();
            let n = conn.execute(
                "DELETE FROM queries WHERE ts_ms < ?1",
                params![now - (retention_seconds as i64 * 1000)],
            )?;
            Ok(n)
        })
        .await
        .context("spawn purge_old_queries")?
    }

    pub async fn purge_old_upstream_events(
        &self,
        retention_seconds: u64,
        now: i64,
    ) -> Result<usize> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let conn = this.inner.lock().unwrap();
            let n = conn.execute(
                "DELETE FROM upstream_events WHERE ts_ms < ?1",
                params![now - (retention_seconds as i64 * 1000)],
            )?;
            Ok(n)
        })
        .await
        .context("spawn purge_old_upstream_events")?
    }

    pub async fn cache_count(&self) -> Result<usize> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || -> Result<usize> {
            let conn = this.inner.lock().unwrap();
            let n: i64 = conn.query_row("SELECT COUNT(*) FROM cache", [], |r| r.get(0))?;
            Ok(n.max(0) as usize)
        })
        .await
        .context("spawn cache_count")?
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  listener TEXT NOT NULL,
  transport TEXT NOT NULL,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  qtype_name TEXT,
  qclass INTEGER NOT NULL,
  cache_key TEXT NOT NULL,
  rcode INTEGER,
  served_from TEXT,
  upstream TEXT,
  latency_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_queries_ts ON queries(ts_ms);
CREATE INDEX IF NOT EXISTS idx_queries_key_ts ON queries(cache_key,ts_ms);

CREATE TABLE IF NOT EXISTS cache (
  cache_key TEXT PRIMARY KEY,
  qname TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  qclass INTEGER NOT NULL,
  rcode INTEGER NOT NULL,
  raw_answer BLOB,
  answer_fingerprint TEXT,
  fetched_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  last_query_at_ms INTEGER NOT NULL,
  query_count INTEGER NOT NULL DEFAULT 0,
  hot_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  source_upstream TEXT,
  ttl_min_seconds INTEGER,
  expires_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cache_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cache_key TEXT NOT NULL REFERENCES cache(cache_key) ON DELETE CASCADE,
  section TEXT NOT NULL,
  rr_name TEXT NOT NULL,
  rr_type INTEGER NOT NULL,
  rr_class INTEGER NOT NULL,
  ttl_seconds INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  rdata TEXT,
  rr_wire BLOB,
  fetched_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_key ON cache_records(cache_key);
CREATE INDEX IF NOT EXISTS idx_records_expiry ON cache_records(expires_at_ms);

CREATE TABLE IF NOT EXISTS upstream_answers (
  cache_key TEXT NOT NULL,
  upstream TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  success INTEGER NOT NULL,
  rcode INTEGER,
  answer_fingerprint TEXT,
  raw_answer BLOB,
  latency_ms INTEGER,
  PRIMARY KEY (cache_key,upstream,ts_ms)
);

CREATE TABLE IF NOT EXISTS upstream_events (
  ts_ms INTEGER NOT NULL,
  upstream TEXT NOT NULL,
  event TEXT NOT NULL,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY,value TEXT);
"#;

#[cfg(test)]
mod tests {
    #[test]
    fn schema_has_no_source_ip_columns() {
        let schema = super::SCHEMA.to_lowercase();
        for forbidden in [
            "client_ip",
            "source_ip",
            "remote_addr",
            "peer_ip",
            "client_address",
            "source_address",
        ] {
            assert!(!schema.contains(forbidden), "schema contains {forbidden}");
        }
    }
}
