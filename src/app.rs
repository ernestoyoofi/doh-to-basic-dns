use std::{collections::HashMap, sync::Arc, time::Instant};

use anyhow::Result;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, Record, RecordType},
};
use tokio::sync::{Mutex, Notify};

use crate::{
    config::Config,
    dns::*,
    store::{Store, now_ms},
    upstream::UpstreamManager,
};

pub struct App {
    pub config: Config,
    pub store: Store,
    pub upstream: UpstreamManager,
    pub local_records: Vec<Record>,
    inflight: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
}

impl App {
    pub async fn new(config: Config) -> Result<Arc<Self>> {
        let store = Store::open(&config.cache.sqlite_path).await?;
        let upstream = UpstreamManager::new(config.upstream.clone(), store.clone()).await?;
        let local_records = if config.custom_dns.enabled {
            custom_records(&config.custom_dns)?
        } else {
            Vec::new()
        };
        Ok(Arc::new(Self {
            config,
            store,
            upstream,
            local_records,
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }))
    }

    pub async fn handle_query(&self, query: Message, listener: &str, transport: &str) -> Message {
        let started = Instant::now();
        let original_id = query.metadata.id;
        let (qname, qtype, qtype_name, qclass) = query_info(&query);
        let cache_key = cache_key(&query).unwrap_or_default();
        let transport = transport.to_owned();
        let listener = listener.to_owned();
        metrics::gauge!("doh_to_dns_requests_in_flight").increment(1.0);
        let (response, served_from) = self.process(query.clone(), &listener, &transport).await;
        metrics::gauge!("doh_to_dns_requests_in_flight").decrement(1.0);
        let rcode = u16::from(response.metadata.response_code);
        let latency = started.elapsed().as_millis() as i64;
        metrics::counter!("doh_to_dns_requests_total", "listener"=>listener.clone(), "transport"=>transport.clone(), "qtype"=>qtype_name.clone(), "qclass"=>qclass.to_string(), "rcode"=>rcode_name(rcode), "served_from"=>served_from.clone()).increment(1);
        metrics::histogram!("doh_to_dns_request_duration_seconds", "transport"=>transport.clone())
            .record(started.elapsed().as_secs_f64());
        let log = crate::store::QueryLogEntry {
            ts_ms: now_ms(),
            listener,
            transport,
            qname,
            qtype,
            qtype_name,
            qclass,
            cache_key,
            rcode,
            served_from,
            upstream: None,
            latency_ms: latency,
        };
        let store = self.store.clone();
        tokio::spawn(async move {
            let _ = store.log_query(log).await;
        });
        let mut response = response;
        response.metadata.id = original_id;
        response
    }

    async fn process(
        &self,
        query: Message,
        _listener: &str,
        _transport: &str,
    ) -> (Message, String) {
        if !is_read_only_query(&query) {
            if query.metadata.op_code != OpCode::Query
                || query.metadata.message_type != MessageType::Query
            {
                return (not_implemented_response(&query), "rejected".into());
            }
            return (refused_response(&query), "rejected".into());
        }
        if query.queries.is_empty() {
            return (formerr_response(&query), "formerr".into());
        }
        let q = query.queries.first().cloned().unwrap();
        if matches!(q.query_type, RecordType::AXFR | RecordType::IXFR) {
            return (refused_response(&query), "rejected".into());
        }

        if self.config.custom_dns.enabled
            && let Some(mut response) = local_answer(
                &query,
                &self.local_records,
                &self.config.custom_dns.local_only_zones,
                self.config.custom_dns.override_upstream,
            )
        {
            response = finalize_response(
                response,
                &query,
                None,
                now_ms(),
                self.config.cache.min_ttl_seconds,
                self.config.cache.max_ttl_seconds,
            );
            metrics::counter!("doh_to_dns_cache_local_total").increment(1);
            return (response, "local".into());
        }

        let key = cache_key(&query).unwrap_or_default();
        let now = now_ms();
        if let Ok(Some(cached)) = self.store.cache_get(&key).await
            && cached.expires_at_ms > now
            && let Ok(msg) = Message::from_vec(&cached.raw_answer)
        {
            let _ = self.store.cache_touch(&key).await;
            metrics::counter!("doh_to_dns_cache_hits_total").increment(1);
            return (
                finalize_response(
                    msg,
                    &query,
                    Some(cached.fetched_at_ms),
                    now,
                    self.config.cache.min_ttl_seconds,
                    self.config.cache.max_ttl_seconds,
                ),
                "cache".into(),
            );
        }
        metrics::counter!("doh_to_dns_cache_misses_total").increment(1);

        // Request coalescing for identical keys.
        let (leader, notify) = self.acquire_inflight(&key).await;
        if !leader {
            let notify = notify.clone();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(self.config.upstream.request_timeout_seconds),
                notify.notified(),
            )
            .await;
            let now = now_ms();
            if let Ok(Some(cached)) = self.store.cache_get(&key).await
                && cached.expires_at_ms > now
                && let Ok(msg) = Message::from_vec(&cached.raw_answer)
            {
                let _ = self.store.cache_touch(&key).await;
                return (
                    finalize_response(
                        msg,
                        &query,
                        Some(cached.fetched_at_ms),
                        now,
                        self.config.cache.min_ttl_seconds,
                        self.config.cache.max_ttl_seconds,
                    ),
                    "cache".into(),
                );
            }
            return (servfail_response(&query), "servfail".into());
        }

        let selected = self.upstream.query(&query).await;
        self.release_inflight(&key, &notify).await;
        let Some(selected) = selected else {
            return (servfail_response(&query), "servfail".into());
        };
        let mut message = selected.message;
        message.metadata.id = query.metadata.id;
        message.metadata.message_type = MessageType::Response;
        let raw = message.to_vec().unwrap_or_else(|_| selected.raw.clone());
        let fetched_at = now_ms();
        let (records, ttl_min, expires_at) = response_cache_records(
            &message,
            fetched_at,
            self.config.cache.min_ttl_seconds,
            self.config.cache.max_ttl_seconds,
        );
        let mut expires_at = expires_at;
        if records.is_empty()
            && self.config.cache.negative_caching
            && let Some(ttl) = negative_ttl(&message)
        {
            let is_negative = message.metadata.response_code == ResponseCode::NXDomain
                || (message.metadata.response_code == ResponseCode::NoError
                    && message.answers.is_empty());
            if is_negative {
                expires_at = fetched_at
                    + (ttl.clamp(
                        self.config.cache.min_ttl_seconds,
                        self.config.cache.max_ttl_seconds,
                    ) as i64
                        * 1000);
            }
        }
        let should_cache = expires_at > fetched_at
            && (message.metadata.response_code != ResponseCode::ServFail)
            && (message.metadata.response_code != ResponseCode::Refused)
            && (message.metadata.response_code != ResponseCode::FormErr)
            && (message.metadata.response_code != ResponseCode::NotImp);
        if should_cache {
            let qname = q.name.to_lowercase().to_string();
            let qtype = u16::from(q.query_type);
            let qclass = u16::from(q.query_class);
            let rcode = u16::from(message.metadata.response_code);
            if let Err(e) = self
                .store
                .cache_put(
                    &key,
                    &qname,
                    qtype,
                    qclass,
                    rcode,
                    &raw,
                    &selected.fingerprint,
                    fetched_at,
                    expires_at,
                    ttl_min,
                    Some(&selected.upstream),
                    records,
                )
                .await
            {
                tracing::warn!(event="sqlite_cache_write_failed",error=%e,"could not cache response");
                metrics::counter!("doh_to_dns_sqlite_errors_total").increment(1);
            }
        }
        (
            finalize_response(
                message,
                &query,
                None,
                fetched_at,
                self.config.cache.min_ttl_seconds,
                self.config.cache.max_ttl_seconds,
            ),
            selected.served_from,
        )
    }

    async fn acquire_inflight(&self, key: &str) -> (bool, Arc<Notify>) {
        let mut map = self.inflight.lock().await;
        if let Some(n) = map.get(key) {
            (false, n.clone())
        } else {
            let n = Arc::new(Notify::new());
            map.insert(key.to_owned(), n.clone());
            (true, n)
        }
    }
    async fn release_inflight(&self, key: &str, notify: &Arc<Notify>) {
        let mut map = self.inflight.lock().await;
        map.remove(key);
        notify.notify_waiters();
        notify.notify_one();
    }

    pub async fn refresh_hot_once(self: &Arc<Self>) -> Result<()> {
        let now = now_ms();
        let window_ms = (self.config.cache.refresh_window_seconds as i64) * 1000;
        let candidates = self.store.refresh_candidates(window_ms, now).await?;
        for key in candidates {
            let hot = self
                .store
                .hot_count(&key, self.config.cache.hot_window_seconds)
                .await
                .unwrap_or(0);
            if hot >= self.config.cache.hot_threshold {
                self.refresh_key(&key).await;
                metrics::counter!("doh_to_dns_cache_refresh_total").increment(1);
            } else {
                self.store.mark_archived(&key).await?;
            }
        }
        let count = self.store.cache_count().await?;
        metrics::gauge!("doh_to_dns_cache_entries").set(count as f64);
        Ok(())
    }

    async fn refresh_key(&self, key: &str) {
        let mut parts = key.splitn(3, '|');
        let qname = parts.next().unwrap_or(".");
        let qtype = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1);
        let qclass = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(1);
        let name = Name::from_ascii(qname).unwrap_or_else(|_| Name::root());
        let rtype = RecordType::from(qtype);
        let class = DNSClass::from(qclass);
        let mut query = Message::query();
        query.metadata.id = 0;
        query.metadata.recursion_desired = true;
        query.queries.clear();
        let mut q = Query::query(name, rtype);
        q.query_class = class;
        query.add_query(q);
        if let Some(selected) = self.upstream.query(&query).await {
            let message = selected.message;
            let raw = message.to_vec().unwrap_or(selected.raw);
            let fetched_at = now_ms();
            let (records, ttl_min, expires_at) = response_cache_records(
                &message,
                fetched_at,
                self.config.cache.min_ttl_seconds,
                self.config.cache.max_ttl_seconds,
            );
            let q = query.queries.first().cloned().unwrap();
            let _ = self
                .store
                .cache_put(
                    key,
                    &q.name.to_lowercase().to_string(),
                    u16::from(q.query_type),
                    u16::from(q.query_class),
                    u16::from(message.metadata.response_code),
                    &raw,
                    &selected.fingerprint,
                    fetched_at,
                    expires_at,
                    ttl_min,
                    Some(&selected.upstream),
                    records,
                )
                .await;
        } else {
            metrics::counter!("doh_to_dns_cache_refresh_failures_total").increment(1);
        }
    }

    pub async fn cleanup_once(&self) -> Result<()> {
        let now = now_ms();
        let idle_ms = (self.config.cache.idle_delete_seconds as i64) * 1000;
        let deleted = self.store.cleanup_idle(idle_ms, now).await?;
        if deleted > 0 {
            tracing::info!(
                event = "cache_idle_deleted",
                deleted,
                "cache idle cleanup completed"
            );
        }
        self.store
            .enforce_max_entries(self.config.cache.max_cache_entries)
            .await?;
        let count = self.store.cache_count().await?;
        metrics::gauge!("doh_to_dns_cache_entries").set(count as f64);
        Ok(())
    }

    pub async fn purge_logs_once(&self) -> Result<()> {
        let now = now_ms();
        self.store
            .purge_old_queries(self.config.cache.query_log_retention_seconds, now)
            .await?;
        self.store
            .purge_old_upstream_events(self.config.cache.upstream_log_retention_seconds, now)
            .await?;
        Ok(())
    }
}

fn rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _other => "UNKNOWN",
    }
    .into()
}

fn negative_ttl(message: &Message) -> Option<u32> {
    message
        .authorities
        .iter()
        .find_map(|record| match &record.data {
            hickory_proto::rr::RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        })
}
