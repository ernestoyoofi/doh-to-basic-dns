use std::{
    collections::HashMap,
    fs,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::StreamExt;
use hickory_net::{
    NetError,
    h2::HttpsClientStream,
    h3::H3ClientStream,
    http::SetHeaders,
    quic::QuicClientStream,
    runtime::{RuntimeProvider, Spawn, TokioRuntimeProvider},
    tls::tls_client_connect,
    xfer::{DnsExchange, DnsHandle, DnsMultiplexer, DnsRequestSender},
};
use hickory_proto::op::{DnsRequest, Message, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    version,
};
use url::Url;

use crate::config::{UpstreamConfig, UpstreamConfigEntry};
use crate::dns::{response_fingerprint, response_is_success};
use crate::store::{Store, UpstreamAnswerLog, now_ms};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct UpstreamResult {
    pub upstream: String,
    pub message: Message,
    pub raw: Vec<u8>,
    pub success: bool,
    pub rcode: Option<u16>,
    pub fingerprint: Option<String>,
    pub latency_ms: i64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct SelectedResponse {
    pub message: Message,
    pub raw: Vec<u8>,
    pub upstream: String,
    pub served_from: String,
    pub fingerprint: String,
}

enum GroupResult {
    Success(Box<SelectedResponse>),
    Failed,
    Conflict,
}

#[derive(Clone)]
pub struct UpstreamManager {
    config: UpstreamConfig,
    store: Store,
    headers_cache: Arc<HashMap<String, StaticHeaders>>,
}

impl UpstreamManager {
    pub async fn new(config: UpstreamConfig, store: Store) -> Result<Self> {
        let mut headers_cache = HashMap::new();
        for u in config.primary.iter().chain(config.fallback.iter()) {
            headers_cache.insert(u.name.clone(), StaticHeaders(build_headers(u)?));
        }
        Ok(Self {
            config,
            store,
            headers_cache: Arc::new(headers_cache),
        })
    }

    pub async fn query(&self, query: &Message) -> Option<SelectedResponse> {
        let primary = self.available_upstreams(&self.config.primary);
        let n = if self.config.mode == "failover" {
            primary.len()
        } else {
            self.config.fanout.min(primary.len()).max(1)
        };
        let selected_primary = if primary.is_empty() {
            Vec::new()
        } else {
            primary.into_iter().take(n).collect::<Vec<_>>()
        };

        let mut should_fallback = false;
        let mut any_failed = false;
        let selected_is_empty = selected_primary.is_empty();
        if self.config.mode == "failover" {
            for upstream in selected_primary {
                match self.try_group(query, vec![upstream], "upstream").await {
                    GroupResult::Success(sel) => return Some(*sel),
                    GroupResult::Conflict => {
                        if self.config.fallback_on_conflict {
                            should_fallback = true;
                        }
                    }
                    GroupResult::Failed => {
                        any_failed = true;
                    }
                }
            }
        } else {
            match self.try_group(query, selected_primary, "fanout").await {
                GroupResult::Success(sel) => return Some(*sel),
                GroupResult::Conflict => should_fallback = self.config.fallback_on_conflict,
                GroupResult::Failed => should_fallback = true,
            }
        }
        should_fallback = should_fallback || any_failed || selected_is_empty;

        if should_fallback && self.config.fallback_enabled && !self.config.fallback.is_empty() {
            let fallback = self.available_upstreams(&self.config.fallback);
            let n = self.config.fanout.min(fallback.len()).max(1);
            match self
                .try_group(query, fallback.into_iter().take(n).collect(), "fallback")
                .await
            {
                GroupResult::Success(sel) => return Some(*sel),
                GroupResult::Conflict | GroupResult::Failed => {}
            }
        }
        None
    }

    async fn try_group(
        &self,
        query: &Message,
        upstreams: Vec<&UpstreamConfigEntry>,
        served_from: &str,
    ) -> GroupResult {
        if upstreams.is_empty() {
            return GroupResult::Failed;
        }
        let cache_key = crate::dns::cache_key(query).unwrap_or_default();
        let mut futs = Vec::new();
        for upstream in upstreams {
            let this = self.clone();
            let query = query.clone();
            let upstream_name = upstream.name.clone();
            let upstream_clone = upstream.clone();
            let cache_key = cache_key.clone();
            futs.push(async move {
                this.send_one(&query, &upstream_clone, &upstream_name, &cache_key)
                    .await
            });
        }
        let results = futures::future::join_all(futs).await;
        let n = results.len();
        let successful = results
            .iter()
            .filter(|r| r.success)
            .cloned()
            .collect::<Vec<_>>();
        let min_success = self.config.min_success.max(1);
        if successful.len() < min_success {
            log_group_failed(&cache_key, served_from);
            return GroupResult::Failed;
        }

        let quorum_required = if self.config.agreement == "first_success" {
            1
        } else if self.config.agreement == "strict" || self.config.quorum == "strict" {
            n
        } else if let Ok(explicit) = self.config.quorum.parse::<usize>() {
            explicit.max(1)
        } else {
            (n / 2) + 1
        };
        let mut counts: HashMap<String, Vec<&UpstreamResult>> = HashMap::new();
        for result in &successful {
            counts
                .entry(result.fingerprint.clone().unwrap_or_default())
                .or_default()
                .push(result);
        }
        let best = counts.into_iter().max_by_key(|(_, v)| v.len());
        match best {
            Some((_, group)) if group.len() >= quorum_required => {
                let chosen = group[0];
                metrics::counter!("doh_to_dns_upstream_quorum_total", "served_from"=>served_from.to_owned()).increment(1);
                GroupResult::Success(Box::new(SelectedResponse {
                    message: chosen.message.clone(),
                    raw: chosen.raw.clone(),
                    upstream: chosen.upstream.clone(),
                    served_from: served_from.into(),
                    fingerprint: chosen.fingerprint.clone().unwrap_or_default(),
                }))
            }
            _ => {
                metrics::counter!("doh_to_dns_upstream_conflict_total").increment(1);
                let _ = self
                    .store
                    .log_upstream_event(served_from, "conflict", Some(&cache_key))
                    .await;
                GroupResult::Conflict
            }
        }
    }

    async fn send_one(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        name: &str,
        cache_key: &str,
    ) -> UpstreamResult {
        let started = Instant::now();
        let protocol = upstream.normalized_protocol();
        let timeout_seconds = upstream
            .timeout_seconds
            .unwrap_or(self.config.request_timeout_seconds);
        let mut last_result: Option<Result<Vec<u8>>> = None;
        for _ in 0..=self.config.retries {
            match tokio::time::timeout(
                Duration::from_secs(timeout_seconds),
                self.send_inner(query, upstream),
            )
            .await
            {
                Ok(Ok(raw)) => {
                    last_result = Some(Ok(raw));
                    break;
                }
                Ok(Err(e)) => last_result = Some(Err(e)),
                Err(_) => last_result = Some(Err(anyhow::anyhow!("upstream timeout"))),
            }
        }
        let result = last_result.unwrap_or_else(|| Err(anyhow::anyhow!("upstream failed")));
        let latency = started.elapsed().as_millis() as i64;
        let out = match result {
            Ok(raw) => match Message::from_vec(&raw) {
                Ok(mut msg) => {
                    msg.metadata.id = query.metadata.id;
                    let success = response_is_success(&msg);
                    let fingerprint = Some(response_fingerprint(&msg));
                    let rcode = Some(u16::from(msg.metadata.response_code));
                    UpstreamResult {
                        upstream: name.into(),
                        message: msg,
                        raw,
                        success,
                        rcode,
                        fingerprint,
                        latency_ms: latency,
                    }
                }
                Err(_) => failed_result(name, latency),
            },
            Err(_) => failed_result(name, latency),
        };
        metrics::counter!("doh_to_dns_upstream_requests_total", "upstream"=>name.to_owned(), "protocol"=>protocol.clone(), "outcome"=>if out.success {"success"}else{"failed"}.to_owned()).increment(1);
        metrics::histogram!("doh_to_dns_upstream_duration_seconds", "upstream"=>name.to_owned(), "protocol"=>protocol).record(latency as f64/1000.0);
        let log = UpstreamAnswerLog {
            cache_key: cache_key.into(),
            upstream: name.into(),
            ts_ms: now_ms(),
            success: out.success,
            rcode: out.rcode,
            answer_fingerprint: out.fingerprint.clone(),
            raw_answer: out.raw.clone(),
            latency_ms: latency,
        };
        let _ = self.store.log_upstream_answer(log).await;
        if !out.success {
            metrics::counter!("doh_to_dns_upstream_down_total", "upstream"=>name.to_owned())
                .increment(1);
            let _ = self
                .store
                .log_upstream_event(name, "upstream_down", None)
                .await;
            tracing::warn!(
                event = "upstream_down",
                upstream = name,
                cache_key = cache_key,
                protocol = upstream.normalized_protocol(),
                "upstream request failed"
            );
        }
        out
    }

    async fn send_inner(&self, query: &Message, upstream: &UpstreamConfigEntry) -> Result<Vec<u8>> {
        let protocol = upstream.normalized_protocol();
        let mut q = query.clone();
        q.metadata.id = 0;
        q.metadata.message_type = hickory_proto::op::MessageType::Query;
        q.metadata.op_code = hickory_proto::op::OpCode::Query;
        if self.config.no_source_ip_forwarding
            && let Some(edns) = q.edns.as_mut()
        {
            edns.options_mut().remove(EdnsCode::Subnet);
        }
        let remote = resolve_remote(upstream, self.config.connect_timeout_seconds).await?;
        match protocol.as_str() {
            "https" => self.send_doh(&q, upstream, remote).await,
            "h3" => self.send_doh3(&q, upstream, remote).await,
            "tls" => self.send_dot(&q, upstream, remote).await,
            "quic" => self.send_doq(&q, upstream, remote).await,
            _ => bail!("strict encrypted upstream required; plain DNS upstream is disabled"),
        }
    }

    async fn send_doh(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        remote: SocketAddr,
    ) -> Result<Vec<u8>> {
        let server_name = server_name(upstream, remote)?;
        let tls = tls_config(upstream)?;
        let headers = self
            .headers_cache
            .get(&upstream.name)
            .cloned()
            .unwrap_or(StaticHeaders(Vec::new()));
        let provider = TokioRuntimeProvider::default();
        let path = Arc::from(query_path(upstream));
        if upstream.method.eq_ignore_ascii_case("GET") {
            return self
                .send_doh_get(query, upstream, remote, &server_name)
                .await;
        }
        let mut builder = HttpsClientStream::builder(Arc::new(tls), provider.clone());
        builder.set_headers(Arc::new(headers));
        builder.request_timeout(Duration::from_secs(
            upstream
                .timeout_seconds
                .unwrap_or(self.config.request_timeout_seconds),
        ));
        let exchange = builder
            .exchange(remote, Arc::from(server_name.clone()), path)
            .await
            .context("connect DoH HTTP/2")?;
        let mut stream = exchange.send(DnsRequest::from(query.clone()));
        let response = stream
            .next()
            .await
            .context("no DoH response")?
            .context("DoH response error")?;
        Ok(response.into_buffer())
    }

    async fn send_doh_get(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        _remote: SocketAddr,
        server_name: &str,
    ) -> Result<Vec<u8>> {
        let mut url = Url::parse(
            &upstream
                .url
                .clone()
                .unwrap_or_else(|| format!("https://{server_name}{}", query_path(upstream))),
        )
        .context("invalid DoH URL")?;
        if url.host_str().is_none() {
            bail!("DoH GET requires URL host");
        }

        let wire = query.to_vec().context("encode DNS query")?;
        let encoded = URL_SAFE_NO_PAD.encode(wire);
        url.query_pairs_mut().append_pair("dns", &encoded);
        let tls = tls_config(upstream)?;
        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .resolve(server_name, _remote)
            .danger_accept_invalid_certs(upstream.insecure_skip_verify)
            .timeout(Duration::from_secs(
                upstream
                    .timeout_seconds
                    .unwrap_or(self.config.request_timeout_seconds),
            ))
            .user_agent("doh-to-dns");
        if let Some(ca) = &upstream.ca_cert {
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(ca.as_bytes()).context("parse CA cert")?,
            );
        }
        if let Some(ca_file) = &upstream.ca_cert_file {
            let pem = fs::read(ca_file).context("read CA cert")?;
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(&pem).context("parse CA cert")?,
            );
        }
        if let (Some(cert), Some(key)) = (&upstream.cert_file, &upstream.key_file) {
            let cert = fs::read(cert)?;
            let key = fs::read(key)?;
            let mut pem = cert.clone();
            pem.extend_from_slice(b"\n");
            pem.extend_from_slice(&key);
            builder = builder
                .identity(reqwest::Identity::from_pem(&pem).context("parse client identity")?);
        }
        let _ = tls;
        let client = builder.build().context("build DoH GET client")?;
        let mut req = client.get(url).header("Accept", "application/dns-message");
        for (name, value) in self
            .headers_cache
            .get(&upstream.name)
            .cloned()
            .unwrap_or(StaticHeaders(Vec::new()))
            .0
        {
            req = req.header(name, value);
        }
        let response = req.send().await.context("send DoH GET")?;
        if !response.status().is_success() {
            bail!("DoH HTTP status {}", response.status());
        }
        let body = response.bytes().await.context("read DoH GET response")?;
        Ok(body.to_vec())
    }

    async fn send_doh3(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        remote: SocketAddr,
    ) -> Result<Vec<u8>> {
        let server_name = server_name(upstream, remote)?;
        let tls = tls_config(upstream)?;
        let provider = TokioRuntimeProvider::default();
        let headers = self
            .headers_cache
            .get(&upstream.name)
            .cloned()
            .unwrap_or(StaticHeaders(Vec::new()));
        let mut builder = H3ClientStream::builder()
            .crypto_config(tls)
            .request_timeout(Duration::from_secs(
                upstream
                    .timeout_seconds
                    .unwrap_or(self.config.request_timeout_seconds),
            ))
            .disable_grease(upstream.disable_grease);
        builder.set_headers(Arc::new(headers));
        let stream = builder
            .build(
                remote,
                Arc::from(server_name),
                Arc::from(query_path(upstream)),
            )
            .await
            .context("connect DoH3")?;
        let (exchange, bg) = DnsExchange::<TokioRuntimeProvider>::from_stream(stream);
        provider.create_handle().spawn_bg(bg);
        let mut out = exchange.send(DnsRequest::from(query.clone()));
        let response = out
            .next()
            .await
            .context("no DoH3 response")?
            .context("DoH3 response error")?;
        Ok(response.into_buffer())
    }

    async fn send_dot(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        remote: SocketAddr,
    ) -> Result<Vec<u8>> {
        let server_name = server_name(upstream, remote)?;
        let dns_server_name = ServerName::try_from(server_name.clone())
            .context("invalid DoT server name")?
            .to_owned();
        let tls = Arc::new(tls_config(upstream)?);
        let provider = TokioRuntimeProvider::default();
        let (future, sender) = tls_client_connect(remote, dns_server_name, tls, provider.clone());
        let stream = future.await.context("connect DoT")?;
        let multiplexer = DnsMultiplexer::new(stream, sender).with_timeout(Duration::from_secs(
            upstream
                .timeout_seconds
                .unwrap_or(self.config.request_timeout_seconds),
        ));
        let (exchange, bg) = DnsExchange::<TokioRuntimeProvider>::from_stream(multiplexer);
        provider.create_handle().spawn_bg(bg);
        let mut out = exchange.send(DnsRequest::from(query.clone()));
        let response = out
            .next()
            .await
            .context("no DoT response")?
            .context("DoT response error")?;
        Ok(response.into_buffer())
    }

    async fn send_doq(
        &self,
        query: &Message,
        upstream: &UpstreamConfigEntry,
        remote: SocketAddr,
    ) -> Result<Vec<u8>> {
        let server_name = server_name(upstream, remote)?;
        let tls = tls_config(upstream)?;
        let _provider = TokioRuntimeProvider::default();
        let timeout = Duration::from_secs(
            upstream
                .timeout_seconds
                .unwrap_or(self.config.request_timeout_seconds),
        );
        let mut stream = QuicClientStream::builder()
            .crypto_config(tls)
            .request_timeout(timeout)
            .build(remote, Arc::from(server_name))
            .await
            .context("connect DoQ")?;
        let mut request = DnsRequest::from(query.clone());
        request.metadata.id = 0;
        let mut out = stream.send_message(request);
        let response = out
            .next()
            .await
            .context("no DoQ response")?
            .context("DoQ response error")?;
        Ok(response.into_buffer())
    }

    fn available_upstreams<'a>(
        &self,
        upstreams: &'a [UpstreamConfigEntry],
    ) -> Vec<&'a UpstreamConfigEntry> {
        upstreams
            .iter()
            .filter(|u| {
                let protocol = u.normalized_protocol();
                if self.config.strict_encrypted
                    && !matches!(protocol.as_str(), "https" | "h3" | "tls" | "quic")
                {
                    return false;
                }
                if self.config.strict_doh_only && !matches!(protocol.as_str(), "https" | "h3") {
                    return false;
                }
                if !self
                    .config
                    .allowed_protocols
                    .iter()
                    .any(|p| normalize_protocol_name(p) == protocol)
                {
                    return false;
                }
                true
            })
            .collect()
    }
}

fn failed_result(name: &str, latency_ms: i64) -> UpstreamResult {
    UpstreamResult {
        upstream: name.into(),
        message: Message::error_msg(0, hickory_proto::op::OpCode::Query, ResponseCode::ServFail),
        raw: Vec::new(),
        success: false,
        rcode: Some(u16::from(ResponseCode::ServFail)),
        fingerprint: None,
        latency_ms,
    }
}
fn log_group_failed(cache_key: &str, served_from: &str) {
    metrics::counter!("doh_to_dns_upstream_conflict_total").increment(1);
    tracing::warn!(
        event = "upstream_group_failed",
        cache_key = cache_key,
        served_from = served_from,
        "no majority or minimum success"
    );
}

fn normalize_protocol_name(p: &str) -> String {
    match p.to_ascii_lowercase().as_str() {
        "doh" => "https".into(),
        "doh3" => "h3".into(),
        "dot" => "tls".into(),
        "doq" => "quic".into(),
        other => other.into(),
    }
}

async fn resolve_remote(
    upstream: &UpstreamConfigEntry,
    connect_timeout_seconds: u64,
) -> Result<SocketAddr> {
    if let Some(ip) = upstream.ip {
        return Ok(SocketAddr::new(ip, default_port(upstream)));
    }
    if let Some(ip) = upstream.bootstrap_ips.first() {
        return Ok(SocketAddr::new(*ip, default_port(upstream)));
    }
    let host = host_for(upstream)?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port(upstream)));
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(connect_timeout_seconds),
        tokio::net::lookup_host((host.as_str(), default_port(upstream))),
    )
    .await
    .context("upstream DNS bootstrap timeout")?
    .context("resolve upstream host")?;
    addrs.into_iter().next().context("no upstream address")
}

fn default_port(upstream: &UpstreamConfigEntry) -> u16 {
    if let Some(port) = upstream.port {
        return port;
    }
    if let Some(url) = &upstream.url
        && let Ok(u) = Url::parse(url)
        && let Some(port) = u.port()
    {
        return port;
    }
    match upstream.normalized_protocol().as_str() {
        "https" => 443,
        "h3" => 443,
        "tls" => 853,
        "quic" => 853,
        _ => 53,
    }
}

fn host_for(upstream: &UpstreamConfigEntry) -> Result<String> {
    if let Some(host) = &upstream.host {
        return Ok(host.clone());
    }
    if let Some(url) = &upstream.url {
        let u = Url::parse(url)?;
        return u.host_str().map(str::to_owned).context("URL host missing");
    }
    if let Some(ip) = upstream.ip {
        return Ok(ip.to_string());
    }
    bail!("upstream host missing")
}

fn server_name(upstream: &UpstreamConfigEntry, remote: SocketAddr) -> Result<String> {
    if let Some(name) = &upstream.server_name {
        return Ok(name.clone());
    }
    if let Some(name) = &upstream.host_override {
        return Ok(name.clone());
    }
    if let Some(host) = &upstream.host {
        return Ok(host.clone());
    }
    if let Some(url) = &upstream.url
        && let Some(host) = Url::parse(url)?.host_str()
    {
        return Ok(host.into());
    }
    Ok(remote.ip().to_string())
}

fn query_path(upstream: &UpstreamConfigEntry) -> String {
    if let Some(url) = &upstream.url
        && let Ok(u) = Url::parse(url)
    {
        return u.path().to_string();
    }
    upstream.path.clone()
}

fn build_headers(
    upstream: &UpstreamConfigEntry,
) -> Result<Vec<(http::HeaderName, http::HeaderValue)>> {
    let mut out = Vec::new();
    let mut add = |name: &str, value: &str| -> Result<()> {
        let name = http::HeaderName::from_bytes(name.as_bytes()).context("invalid header name")?;
        let value = http::HeaderValue::from_str(value).context("invalid header value")?;
        out.push((name, value));
        Ok(())
    };
    for (name, value) in &upstream.headers {
        add(name, value)?;
    }
    for (name, env_name) in &upstream.headers_from_env {
        let value = std::env::var(env_name)
            .with_context(|| format!("environment variable {env_name} not set"))?;
        add(name, &value)?;
    }
    // Hickory always sets these; inserting replaces matching names. Never log values.
    add("Accept", "application/dns-message")?;
    Ok(out)
}

fn tls_config(upstream: &UpstreamConfigEntry) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = &upstream.ca_cert {
        add_pem_certs(&mut roots, ca.as_bytes())?;
    }
    if let Some(ca_file) = &upstream.ca_cert_file {
        let pem = fs::read(ca_file).context("read CA cert")?;
        add_pem_certs(&mut roots, &pem)?;
    }
    let min_version = if upstream.min_tls_version == "1.3" {
        &version::TLS13
    } else {
        &version::TLS12
    };
    let versions: &[&rustls::SupportedProtocolVersion] =
        if min_version.version == version::TLS13.version {
            &[&version::TLS13]
        } else {
            &[&version::TLS12, &version::TLS13]
        };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("TLS versions")?
        .with_root_certificates(roots);
    let mut config =
        if let (Some(cert_file), Some(key_file)) = (&upstream.cert_file, &upstream.key_file) {
            let certs = load_pem_certs(cert_file)?;
            let key = load_private_key(key_file)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("configure mTLS")?
        } else {
            builder.with_no_client_auth()
        };
    if upstream.insecure_skip_verify {
        tracing::warn!("insecure_skip_verify is set; TLS certificate verification is disabled");
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(NoCertVerifier));
    }
    Ok(config)
}

fn add_pem_certs(roots: &mut RootCertStore, pem: &[u8]) -> Result<()> {
    let mut reader = std::io::BufReader::new(pem);
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert.context("parse PEM certificate")?;
        roots.add(cert).context("add CA certificate")?;
    }
    Ok(())
}
fn load_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let pem = fs::read(path)?;
    let mut reader = std::io::Cursor::new(pem);
    rustls_pemfile::certs(&mut reader)
        .map(|c| c.context("parse certificate"))
        .collect()
}
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let pem = fs::read(path)?;
    let mut reader = std::io::Cursor::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .context("read private key")?
        .context("no private key")
}

#[derive(Clone, Default)]
struct StaticHeaders(Vec<(http::HeaderName, http::HeaderValue)>);
impl SetHeaders for StaticHeaders {
    fn set_headers(&self, map: &mut http::HeaderMap<http::HeaderValue>) -> Result<(), NetError> {
        for (name, value) in &self.0 {
            map.insert(name.clone(), value.clone());
        }
        Ok(())
    }
}

#[derive(Debug)]
struct NoCertVerifier;
impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}
