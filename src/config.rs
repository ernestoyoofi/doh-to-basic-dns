use std::{collections::HashMap, fs, net::IpAddr, path::Path, str::FromStr};

use anyhow::{Context, Result, bail};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub app: AppConfig,
    #[serde(default)]
    pub listeners: ListenerConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub custom_dns: CustomDnsConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
        let cfg: Self = yaml_serde::from_str(&text).context("parse YAML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.upstream.primary.is_empty() && !self.custom_dns.enabled {
            bail!(
                "upstream.primary must contain at least one encrypted upstream or custom_dns.enabled must be true"
            );
        }
        for upstream in self
            .upstream
            .primary
            .iter()
            .chain(self.upstream.fallback.iter())
        {
            upstream.validate()?;
            let protocol = upstream.normalized_protocol();
            if self.upstream.strict_encrypted
                && !self.upstream.allow_plain_dns
                && matches!(protocol.as_str(), "udp" | "tcp")
            {
                bail!(
                    "plain DNS upstream {} is not allowed in strict mode",
                    upstream.name
                );
            }
            if self.upstream.strict_doh_only && !matches!(protocol.as_str(), "https" | "h3") {
                bail!(
                    "upstream {} protocol {} is not allowed when strict_doh_only=true",
                    upstream.name,
                    protocol
                );
            }
            if !self
                .upstream
                .allowed_protocols
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&protocol))
            {
                bail!(
                    "upstream {} protocol {} is not in allowed_protocols",
                    upstream.name,
                    protocol
                );
            }
        }
        if self.cache.refresh_window_seconds == 0 {
            bail!("cache.refresh_window_seconds must be > 0");
        }
        if self.cache.idle_delete_seconds == 0 {
            bail!("cache.idle_delete_seconds must be > 0");
        }
        if self.listeners.ports.is_empty() {
            bail!("listeners.ports must contain at least one port");
        }
        for port in &self.listeners.ports {
            if *port == 0 {
                bail!("listeners.ports must be > 0");
            }
        }
        if self.listeners.transports.is_empty() {
            bail!("listeners.transports must contain at least one transport");
        }
        for transport in &self.listeners.transports {
            if transport != "udp" && transport != "tcp" {
                bail!("unsupported listener transport {transport}");
            }
        }
        if self.metrics.label.trim().is_empty() {
            bail!("metrics.label must not be empty");
        }
        if self.metrics.enable {
            if self.metrics.ports.is_empty() {
                bail!("metrics.ports must contain at least one port");
            }
            for port in &self.metrics.ports {
                if *port == 0 {
                    bail!("metrics.ports must be > 0");
                }
            }
            if self.metrics.address.parse::<IpAddr>().is_err() {
                bail!("metrics.address is not a valid IP address");
            }
            if self.metrics.format != "prometheus" {
                bail!("metrics.format only supports prometheus");
            }
        }
        Ok(())
    }

    pub fn listener(&self) -> &ListenerConfig {
        &self.listeners
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default = "default_log_format")]
    pub log_format: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            workdir: default_workdir(),
            log_format: default_log_format(),
            log_level: default_log_level(),
        }
    }
}

fn default_workdir() -> String {
    "/data".into()
}
fn default_log_format() -> String {
    "json".into()
}
fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    #[serde(default = "default_transports")]
    pub transports: Vec<String>,
    #[serde(default = "default_listen_address")]
    pub address: String,
    #[serde(default = "default_ports", deserialize_with = "deserialize_ports")]
    pub ports: Vec<u16>,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default = "default_udp_buffer")]
    pub udp_buffer_bytes: usize,
    #[serde(default = "default_timeout_seconds")]
    pub read_timeout_seconds: u64,
    #[serde(default = "default_timeout_seconds")]
    pub write_timeout_seconds: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_max_message")]
    pub max_message_bytes: usize,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            transports: default_transports(),
            address: default_listen_address(),
            ports: default_ports(),
            max_concurrent: default_max_concurrent(),
            udp_buffer_bytes: default_udp_buffer(),
            read_timeout_seconds: default_timeout_seconds(),
            write_timeout_seconds: default_timeout_seconds(),
            idle_timeout_seconds: default_idle_timeout(),
            max_message_bytes: default_max_message(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortValue {
    One(u16),
    Many(Vec<u16>),
}

fn deserialize_ports<'de, D>(deserializer: D) -> std::result::Result<Vec<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    match PortValue::deserialize(deserializer)? {
        PortValue::One(port) => Ok(vec![port]),
        PortValue::Many(ports) => Ok(ports),
    }
}

fn default_ports() -> Vec<u16> {
    vec![53]
}
fn default_transports() -> Vec<String> {
    vec!["udp".into(), "tcp".into()]
}
fn default_listen_address() -> String {
    "0.0.0.0".into()
}
fn default_max_concurrent() -> usize {
    256
}
fn default_udp_buffer() -> usize {
    1232
}
fn default_timeout_seconds() -> u64 {
    5
}
fn default_idle_timeout() -> u64 {
    8
}
fn default_max_message() -> usize {
    65535
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    #[serde(default = "default_true")]
    pub strict_encrypted: bool,
    #[serde(default)]
    pub strict_doh_only: bool,
    #[serde(default = "default_allowed_protocols")]
    pub allowed_protocols: Vec<String>,
    #[serde(default)]
    pub allow_plain_dns: bool,
    #[serde(default = "default_true")]
    pub no_silent_downgrade: bool,
    #[serde(default = "default_true")]
    pub no_source_ip_forwarding: bool,
    #[serde(default = "default_fanout_mode")]
    pub mode: String,
    #[serde(default = "default_fanout")]
    pub fanout: usize,
    #[serde(default = "default_min_success")]
    pub min_success: usize,
    #[serde(default = "default_agreement")]
    pub agreement: String,
    #[serde(default = "default_quorum")]
    pub quorum: String,
    #[serde(default = "default_true")]
    pub fallback_on_conflict: bool,
    #[serde(default = "default_true")]
    pub fallback_enabled: bool,
    #[serde(default = "default_timeout_seconds")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_seconds: u64,
    #[serde(default)]
    pub retries: usize,
    #[serde(default = "default_true")]
    pub request_dns_id_zero: bool,
    #[serde(default = "default_true")]
    pub no_source_ip_forwarding_field: bool,
    #[serde(default)]
    pub primary: Vec<UpstreamConfigEntry>,
    #[serde(default)]
    pub fallback: Vec<UpstreamConfigEntry>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            strict_encrypted: true,
            strict_doh_only: false,
            allowed_protocols: default_allowed_protocols(),
            allow_plain_dns: false,
            no_silent_downgrade: true,
            no_source_ip_forwarding: true,
            mode: default_fanout_mode(),
            fanout: default_fanout(),
            min_success: default_min_success(),
            agreement: default_agreement(),
            quorum: default_quorum(),
            fallback_on_conflict: true,
            fallback_enabled: true,
            request_timeout_seconds: default_timeout_seconds(),
            connect_timeout_seconds: default_connect_timeout(),
            retries: 0,
            request_dns_id_zero: true,
            no_source_ip_forwarding_field: true,
            primary: Vec::new(),
            fallback: Vec::new(),
        }
    }
}

fn default_allowed_protocols() -> Vec<String> {
    vec!["https".into(), "h3".into(), "tls".into(), "quic".into()]
}
fn default_fanout_mode() -> String {
    "fanout".into()
}
fn default_fanout() -> usize {
    3
}
fn default_min_success() -> usize {
    1
}
fn default_agreement() -> String {
    "majority".into()
}
fn default_quorum() -> String {
    "majority".into()
}
fn default_connect_timeout() -> u64 {
    2
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfigEntry {
    pub name: String,
    #[serde(default = "default_https")]
    pub protocol: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    #[serde(default)]
    pub bootstrap_ips: Vec<IpAddr>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub host_override: Option<String>,
    #[serde(default = "default_dns_query_path")]
    pub path: String,
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub ca_cert_file: Option<String>,
    #[serde(default)]
    pub ca_cert: Option<String>,
    #[serde(default)]
    pub cert_file: Option<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default = "default_min_tls")]
    pub min_tls_version: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub headers_from_env: HashMap<String, String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub disable_grease: bool,
}

impl UpstreamConfigEntry {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("upstream name cannot be empty");
        }
        let protocol = self.protocol.to_ascii_lowercase();
        let allowed = match protocol.as_str() {
            "https" | "doh" => "https",
            "h3" | "doh3" => "h3",
            "tls" | "dot" => "tls",
            "quic" | "doq" => "quic",
            "udp" | "tcp" => protocol.as_str(),
            _ => bail!("unsupported upstream protocol {}", self.protocol),
        };
        if !matches!(allowed, "https" | "h3" | "tls" | "quic" | "udp" | "tcp") {
            bail!("unsupported protocol {}", self.protocol);
        }
        if let Some(url) = &self.url {
            let parsed = url::Url::parse(url).context("invalid upstream URL")?;
            if parsed.scheme() != "https" {
                bail!("upstream {} URL must use https", self.name);
            }
        }
        if self.host.is_none() && self.url.is_none() && self.ip.is_none() {
            bail!("upstream {} needs host, url, or ip", self.name);
        }
        Ok(())
    }

    pub fn normalized_protocol(&self) -> String {
        match self.protocol.to_ascii_lowercase().as_str() {
            "doh" => "https".into(),
            "doh3" => "h3".into(),
            "dot" => "tls".into(),
            "doq" => "quic".into(),
            other => other.into(),
        }
    }
}

fn default_https() -> String {
    "https".into()
}
fn default_dns_query_path() -> String {
    "/dns-query".into()
}
fn default_post() -> String {
    "POST".into()
}
fn default_min_tls() -> String {
    "1.2".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    #[serde(default = "default_sqlite_path")]
    pub sqlite_path: String,
    #[serde(default = "default_query_log_retention")]
    pub query_log_retention_seconds: u64,
    #[serde(default = "default_query_log_retention")]
    pub upstream_log_retention_seconds: u64,
    #[serde(default = "default_max_cache_entries")]
    pub max_cache_entries: usize,
    #[serde(default = "default_refresh_window")]
    pub refresh_window_seconds: u64,
    #[serde(default = "default_hot_window")]
    pub hot_window_seconds: u64,
    #[serde(default = "default_hot_threshold")]
    pub hot_threshold: u64,
    #[serde(default = "default_idle_delete")]
    pub idle_delete_seconds: u64,
    #[serde(default = "default_true")]
    pub negative_caching: bool,
    #[serde(default)]
    pub serve_stale: bool,
    #[serde(default)]
    pub min_ttl_seconds: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl_seconds: u32,
    #[serde(default)]
    pub cron: CronConfig,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            sqlite_path: default_sqlite_path(),
            query_log_retention_seconds: default_query_log_retention(),
            upstream_log_retention_seconds: default_query_log_retention(),
            max_cache_entries: default_max_cache_entries(),
            refresh_window_seconds: default_refresh_window(),
            hot_window_seconds: default_hot_window(),
            hot_threshold: default_hot_threshold(),
            idle_delete_seconds: default_idle_delete(),
            negative_caching: true,
            serve_stale: false,
            min_ttl_seconds: 0,
            max_ttl_seconds: default_max_ttl(),
            cron: CronConfig::default(),
        }
    }
}

fn default_sqlite_path() -> String {
    "/data/doh-to-dns.db".into()
}
fn default_query_log_retention() -> u64 {
    24 * 60 * 60
}
fn default_max_cache_entries() -> usize {
    10_000
}
fn default_refresh_window() -> u64 {
    30
}
fn default_hot_window() -> u64 {
    300
}
fn default_hot_threshold() -> u64 {
    3
}
fn default_idle_delete() -> u64 {
    180
}
fn default_max_ttl() -> u32 {
    86_400
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CronConfig {
    #[serde(default = "default_refresh_schedule")]
    pub refresh_schedule: String,
    #[serde(default = "default_cleanup_schedule")]
    pub cleanup_schedule: String,
    #[serde(default = "default_log_purge_schedule")]
    pub log_purge_schedule: String,
    #[serde(default = "default_health_schedule")]
    pub health_schedule: String,
}

impl Default for CronConfig {
    fn default() -> Self {
        Self {
            refresh_schedule: default_refresh_schedule(),
            cleanup_schedule: default_cleanup_schedule(),
            log_purge_schedule: default_log_purge_schedule(),
            health_schedule: default_health_schedule(),
        }
    }
}

fn default_refresh_schedule() -> String {
    "*/5 * * * * *".into()
}
fn default_cleanup_schedule() -> String {
    "0 * * * * *".into()
}
fn default_log_purge_schedule() -> String {
    "0 0 * * * *".into()
}
fn default_health_schedule() -> String {
    "0 * * * * *".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub override_upstream: bool,
    #[serde(default)]
    pub local_only_zones: Vec<String>,
    #[serde(default = "default_local_ttl")]
    pub default_ttl_seconds: u32,
    #[serde(default)]
    pub records: Vec<CustomRecordConfig>,
}

impl Default for CustomDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            override_upstream: true,
            local_only_zones: Vec::new(),
            default_ttl_seconds: default_local_ttl(),
            records: Vec::new(),
        }
    }
}

fn default_local_ttl() -> u32 {
    300
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRecordConfig {
    pub name: Option<String>,
    #[serde(default = "default_in")]
    pub class: String,
    #[serde(default = "default_a")]
    pub r#type: String,
    pub rdata: Option<String>,
    pub rr: Option<String>,
    pub rdata_hex: Option<String>,
    pub rr_type: Option<u16>,
    #[serde(default)]
    pub raw_rr_hex: Option<String>,
    #[serde(default)]
    pub ttl: Option<u32>,
}

fn default_in() -> String {
    "IN".into()
}
fn default_a() -> String {
    "A".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_metrics_label")]
    pub label: String,
    #[serde(default = "default_metrics_address")]
    pub address: String,
    #[serde(
        default = "default_metrics_ports",
        deserialize_with = "deserialize_ports"
    )]
    pub ports: Vec<u16>,
    #[serde(default = "default_prometheus_format")]
    pub format: String,
    #[serde(default = "default_true")]
    pub include_process_metrics: bool,
    #[serde(default = "default_true")]
    pub loki_support: bool,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            label: default_metrics_label(),
            address: default_metrics_address(),
            ports: default_metrics_ports(),
            format: default_prometheus_format(),
            include_process_metrics: true,
            loki_support: true,
        }
    }
}

fn default_metrics_label() -> String {
    "default".into()
}

fn default_metrics_address() -> String {
    "0.0.0.0".into()
}
fn default_metrics_ports() -> Vec<u16> {
    vec![4000]
}
fn default_prometheus_format() -> String {
    "prometheus".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: default_log_format(),
            level: default_log_level(),
        }
    }
}

fn default_true() -> bool {
    true
}

pub fn parse_dns_class(value: &str) -> Result<DNSClass> {
    DNSClass::from_str(value).with_context(|| format!("invalid DNS class {value}"))
}

pub fn parse_record_type(value: &str) -> Result<RecordType> {
    if let Some(code) = value
        .strip_prefix("TYPE")
        .or_else(|| value.strip_prefix("type"))
        .and_then(|digits| digits.parse::<u16>().ok())
    {
        return Ok(RecordType::Unknown(code));
    }
    RecordType::from_str(value).with_context(|| format!("invalid record type {value}"))
}

pub fn normalized_name(value: &str) -> Result<Name> {
    let mut name = Name::from_ascii(value)
        .or_else(|_| Name::from_utf8(value))
        .context("invalid DNS name")?;
    name.set_fqdn(true);
    Ok(name.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Config {
        let cfg: Config = yaml_serde::from_str(yaml).expect("parse config");
        cfg.validate().expect("validate config");
        cfg
    }

    #[test]
    fn unknown_record_type_is_accepted() {
        assert_eq!(
            parse_record_type("TYPE65400").unwrap(),
            RecordType::Unknown(65400)
        );
        assert_eq!(parse_record_type("A").unwrap(), RecordType::A);
    }

    #[test]
    fn ports_accept_scalar_and_list() {
        let scalar = parse(
            r#"
custom_dns:
  enabled: true
listeners:
  ports: 5300
metrics:
  enable: true
  ports: 4000
"#,
        );
        assert_eq!(scalar.listener().ports, vec![5300]);
        assert_eq!(scalar.metrics.ports, vec![4000]);

        let list = parse(
            r#"
custom_dns:
  enabled: true
listeners:
  ports: [5300, 5301]
metrics:
  enable: true
  ports: [4000, 4001]
"#,
        );
        assert_eq!(list.listener().ports, vec![5300, 5301]);
        assert_eq!(list.metrics.ports, vec![4000, 4001]);
    }

    #[test]
    fn simplified_config_defaults_apply() {
        let cfg = parse(
            r#"
custom_dns:
  enabled: true
"#,
        );
        assert_eq!(cfg.listener().transports, vec!["udp", "tcp"]);
        assert_eq!(cfg.listener().address, "0.0.0.0");
        assert_eq!(cfg.listener().ports, vec![53]);
        assert_eq!(cfg.listener().max_concurrent, 256);
        assert_eq!(cfg.listener().udp_buffer_bytes, 1232);
        assert_eq!(cfg.metrics.label, "default");
        assert_eq!(cfg.metrics.address, "0.0.0.0");
        assert_eq!(cfg.metrics.ports, vec![4000]);
        assert_eq!(cfg.metrics.format, "prometheus");
        assert!(cfg.metrics.include_process_metrics);
        assert!(cfg.metrics.loki_support);
    }

    #[test]
    fn metrics_label_rejects_empty_value() {
        let empty = yaml_serde::from_str::<Config>(
            "metrics:\n  label: \"\"\ncustom_dns:\n  enabled: true\n",
        )
        .expect("parse config");
        assert!(empty.validate().is_err());
    }

    #[test]
    fn removed_fields_are_rejected() {
        let old_app_name = yaml_serde::from_str::<Config>(
            "app:
  name: old
custom_dns:
  enabled: true
",
        );
        assert!(old_app_name.is_err());

        let old_server = yaml_serde::from_str::<Config>(
            "server:
  read_only: true
custom_dns:
  enabled: true
",
        );
        assert!(old_server.is_err());

        let old_listeners = yaml_serde::from_str::<Config>(
            "listeners:
  - port: 53
custom_dns:
  enabled: true
",
        );
        assert!(old_listeners.is_err());

        let old_metrics = yaml_serde::from_str::<Config>(
            "metrics:
  enabled: true
  expose: true
  port: 4000
custom_dns:
  enabled: true
",
        );
        assert!(old_metrics.is_err());
    }
}
