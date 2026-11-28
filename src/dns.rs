use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

use anyhow::{Context, Result};
use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType, rdata::NULL},
    serialize::txt::Parser,
};

use crate::config::{CustomRecordConfig, normalized_name, parse_dns_class, parse_record_type};

pub fn cache_key(message: &Message) -> Option<String> {
    let query = message.queries.first()?;
    Some(format!(
        "{}|{}|{}",
        normalized_qname(query.name()),
        u16::from(query.query_type),
        u16::from(query.query_class)
    ))
}

pub fn normalized_qname(name: &Name) -> String {
    name.to_lowercase().to_string()
}

pub fn query_info(message: &Message) -> (String, u16, String, u16) {
    if let Some(q) = message.queries.first() {
        (
            normalized_qname(q.name()),
            u16::from(q.query_type),
            q.query_type.to_string(),
            u16::from(q.query_class),
        )
    } else {
        ("".into(), 0, "UNKNOWN".into(), 0)
    }
}

pub fn is_read_only_query(message: &Message) -> bool {
    message.metadata.message_type == MessageType::Query
        && message.metadata.op_code == OpCode::Query
        && !matches!(
            message.queries.first().map(|q| q.query_type),
            Some(RecordType::AXFR | RecordType::IXFR)
        )
}

pub fn error_response(query: &Message, rcode: ResponseCode) -> Message {
    let mut response = Message::error_msg(query.metadata.id, query.metadata.op_code, rcode);
    response.queries = query.queries.clone();
    response.edns = query.edns.clone();
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.authoritative = false;
    response
}

pub fn not_implemented_response(query: &Message) -> Message {
    error_response(query, ResponseCode::NotImp)
}
pub fn refused_response(query: &Message) -> Message {
    error_response(query, ResponseCode::Refused)
}
pub fn formerr_response(query: &Message) -> Message {
    error_response(query, ResponseCode::FormErr)
}
pub fn servfail_response(query: &Message) -> Message {
    error_response(query, ResponseCode::ServFail)
}

pub fn finalize_response(
    mut response: Message,
    query: &Message,
    cache_fetched_at_ms: Option<i64>,
    now_ms: i64,
    min_ttl: u32,
    max_ttl: u32,
) -> Message {
    response.metadata.id = query.metadata.id;
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_available = true;
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.authoritative = false;
    if response.queries.is_empty() {
        response.queries = query.queries.clone();
    }
    if response.edns.is_none() {
        response.edns = query.edns.clone();
    }
    if let Some(fetched_at) = cache_fetched_at_ms {
        let elapsed_seconds = now_ms.saturating_sub(fetched_at).max(0) as u32 / 1000;
        adjust_ttls(&mut response, elapsed_seconds, min_ttl, max_ttl);
    } else {
        clamp_ttls(&mut response, min_ttl, max_ttl);
    }
    response
}

pub fn adjust_ttls(message: &mut Message, elapsed_seconds: u32, min_ttl: u32, max_ttl: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        let remaining = record.ttl.saturating_sub(elapsed_seconds);
        record.ttl = remaining.clamp(min_ttl, max_ttl);
    }
}

pub fn clamp_ttls(message: &mut Message, min_ttl: u32, max_ttl: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        record.ttl = record.ttl.clamp(min_ttl, max_ttl);
    }
}

pub fn encode_response(message: &Message, udp_limit: usize) -> Result<Vec<u8>> {
    let bytes = message.to_vec().context("encode DNS response")?;
    if bytes.len() > udp_limit.max(512) {
        let mut truncated = message.truncate();
        truncated.metadata.truncation = true;
        Ok(truncated
            .to_vec()
            .context("encode truncated DNS response")?)
    } else {
        Ok(bytes)
    }
}

pub fn response_is_success(message: &Message) -> bool {
    !matches!(
        message.metadata.response_code,
        ResponseCode::ServFail
            | ResponseCode::Refused
            | ResponseCode::FormErr
            | ResponseCode::NotImp
    )
}

pub fn response_fingerprint(message: &Message) -> String {
    let mut canonical = message.clone();
    canonical.metadata.id = 0;
    canonical.metadata.truncation = false;
    canonical.metadata.recursion_available = false;

    let mut records: Vec<String> = Vec::new();
    for r in &canonical.answers {
        if r.record_type() == RecordType::OPT {
            continue;
        }
        records.push(format!(
            "{}|{}|{}|{}",
            r.name.to_lowercase(),
            u16::from(r.record_type()),
            u16::from(r.dns_class),
            r.data
        ));
    }
    records.sort();
    records.dedup();
    let questions = canonical
        .queries
        .iter()
        .map(|q| {
            format!(
                "{}|{}|{}",
                q.name.to_lowercase(),
                u16::from(q.query_type),
                u16::from(q.query_class)
            )
        })
        .collect::<Vec<_>>();
    let payload = format!(
        "{}|{:?}|{}",
        u16::from(canonical.metadata.response_code),
        questions.join(";"),
        records.join(";")
    );
    let mut hasher = DefaultHasher::new();
    payload.hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

pub fn response_cache_records(
    message: &Message,
    fetched_at_ms: i64,
    min_ttl: u32,
    max_ttl: u32,
) -> (Vec<crate::store::CacheRecordRow>, u32, i64) {
    let mut rows = Vec::new();
    let mut min_seen = u32::MAX;
    let mut min_expiry = i64::MAX;
    for (section, rrset) in [
        ("answer", &message.answers),
        ("authority", &message.authorities),
        ("additional", &message.additionals),
    ] {
        for r in rrset {
            if r.record_type() == RecordType::OPT {
                continue;
            }
            let ttl = r.ttl.clamp(min_ttl, max_ttl);
            min_seen = min_seen.min(ttl);
            let expires = fetched_at_ms + (ttl as i64 * 1000);
            min_expiry = min_expiry.min(expires);
            let wire = encode_record(r).unwrap_or_default();
            rows.push(crate::store::CacheRecordRow {
                section: section.into(),
                rr_name: r.name.to_lowercase().to_string(),
                rr_type: u16::from(r.record_type()),
                rr_class: u16::from(r.dns_class),
                ttl_seconds: ttl,
                expires_at_ms: expires,
                rdata: r.data.to_string(),
                rr_wire: wire,
                fetched_at_ms,
            });
        }
    }
    let ttl_min = if min_seen == u32::MAX { 0 } else { min_seen };
    let expires_at = if min_expiry == i64::MAX {
        fetched_at_ms
    } else {
        min_expiry
    };
    (rows, ttl_min, expires_at)
}

pub fn custom_records(cfg: &crate::config::CustomDnsConfig) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for record in &cfg.records {
        out.extend(parse_custom_record(record, cfg.default_ttl_seconds)?);
    }
    Ok(out)
}

pub fn parse_custom_record(cfg: &CustomRecordConfig, default_ttl: u32) -> Result<Vec<Record>> {
    if let Some(hex) = &cfg.raw_rr_hex {
        return parse_raw_rr_hex(hex);
    }
    if let Some(rr) = &cfg.rr {
        return parse_master_record(rr);
    }
    let name = cfg.name.clone().context("custom record needs name or rr")?;
    let name = normalized_name(&name)?;
    let class = parse_dns_class(&cfg.class)?;
    let ttl = cfg.ttl.unwrap_or(default_ttl);
    let rtype = parse_record_type(&cfg.r#type)?;
    if let Some(hex) = &cfg.rdata_hex {
        let bytes = decode_hex(hex)?;
        let rdata = if bytes.is_empty() {
            RData::Unknown {
                code: rtype,
                rdata: NULL::new(),
            }
        } else {
            RData::Unknown {
                code: rtype,
                rdata: NULL::with(bytes),
            }
        };
        let mut rec = Record::from_rdata(name, ttl, rdata);
        rec.dns_class = class;
        return Ok(vec![rec]);
    }
    let rdata = cfg
        .rdata
        .clone()
        .context("custom record needs rdata, rr, raw_rr_hex, or rdata_hex")?;
    let origin = name.to_string();
    let master = format!("$ORIGIN .\n{name} {ttl} {class} {rtype} {rdata}\n");
    let _ = origin;
    parse_master_record(&master)
}

fn parse_master_record(master: &str) -> Result<Vec<Record>> {
    let input = if master.trim_start().starts_with('$') {
        master.to_string()
    } else {
        format!("$ORIGIN .\n{master}")
    };
    let (_, sets) = Parser::new(input, None, Some(Name::root()))
        .parse()
        .context("parse custom DNS record")?;
    let mut out = Vec::new();
    for (_, set) in sets {
        for record in set {
            out.push(record);
        }
    }
    Ok(out)
}

fn parse_raw_rr_hex(hex: &str) -> Result<Vec<Record>> {
    let bytes = decode_hex(hex)?;
    // Raw RR is wrapped in an empty DNS response to use Hickory's wire decoder.
    let mut packet = vec![0, 0, 0x84, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    packet.extend_from_slice(&bytes);
    let msg = Message::from_vec(&packet).context("parse raw RR hex")?;
    Ok(msg.answers)
}

pub fn decode_hex(input: &str) -> Result<Vec<u8>> {
    let cleaned = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect::<String>();
    let cleaned = cleaned.strip_prefix("0x").unwrap_or(&cleaned);
    if cleaned.len() % 2 != 0 {
        anyhow::bail!("hex string has odd length");
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(Into::into))
        .collect()
}

pub fn local_answer(
    query: &Message,
    records: &[Record],
    local_only_zones: &[String],
    override_upstream: bool,
) -> Option<Message> {
    if query.queries.is_empty() {
        return None;
    }
    let q = query.queries.first().unwrap();
    let qname = q.name.to_lowercase();
    let qtype = q.query_type;
    let qclass = q.query_class;
    let mut answers = Vec::new();
    for r in records {
        if r.name.to_lowercase() != qname {
            continue;
        }
        if r.dns_class != qclass && r.dns_class != DNSClass::ANY {
            continue;
        }
        if qtype != RecordType::ANY && r.record_type() != qtype {
            continue;
        }
        answers.push(r.clone());
    }
    let in_local_zone = local_only_zones.iter().any(|zone| {
        let zone = Name::from_ascii(zone)
            .unwrap_or_else(|_| Name::root())
            .to_lowercase();
        zone.zone_of(&qname)
    });
    if !answers.is_empty() || (override_upstream && in_local_zone) {
        let is_empty = answers.is_empty();
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.queries = query.queries.clone();
        response.answers = answers;
        response.edns = query.edns.clone();
        response.metadata.recursion_available = true;
        response.metadata.recursion_desired = query.metadata.recursion_desired;
        if is_empty {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        Some(response)
    } else {
        None
    }
}

fn encode_record(record: &Record) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut encoder = BinEncoder::new(&mut buf);
    record.emit(&mut encoder).context("encode record")?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{RData, rdata::A};

    #[test]
    fn read_only_rejects_update_and_transfer() {
        let mut query = Message::query();
        query
            .queries
            .push(Query::query(Name::root(), RecordType::A));
        assert!(is_read_only_query(&query));
        let mut update = query.clone();
        update.metadata.op_code = OpCode::Update;
        assert!(!is_read_only_query(&update));
        let mut axfr = query.clone();
        axfr.queries[0].query_type = RecordType::AXFR;
        assert!(!is_read_only_query(&axfr));
    }

    #[test]
    fn cache_key_normalizes_name() {
        let mut query = Message::query();
        query.queries.push(Query::query(
            Name::from_ascii("Example.COM.").unwrap(),
            RecordType::A,
        ));
        assert_eq!(cache_key(&query).unwrap(), "example.com.|1|1");
    }

    #[test]
    fn response_fingerprint_ignores_id_and_ttl() {
        let name = Name::from_ascii("example.com.").unwrap();
        let mut first = Message::query();
        first
            .queries
            .push(Query::query(name.clone(), RecordType::A));
        first.metadata.id = 1;
        first.answers.push(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));

        let mut second = first.clone();
        second.metadata.id = 2;
        second.answers[0].ttl = 30;

        let mut third = first.clone();
        third.answers[0].data = RData::A(A::new(192, 0, 2, 2));

        assert_eq!(response_fingerprint(&first), response_fingerprint(&second));
        assert_ne!(response_fingerprint(&first), response_fingerprint(&third));
    }

    #[test]
    fn local_custom_record_answers_offline() {
        let mut query = Message::query();
        query.queries.push(Query::query(
            Name::from_ascii("router.home.arpa.").unwrap(),
            RecordType::A,
        ));
        let record = Record::from_rdata(
            Name::from_ascii("router.home.arpa.").unwrap(),
            300,
            RData::A(A::new(192, 168, 1, 1)),
        );
        let response = local_answer(&query, &[record], &[], true).unwrap();
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    }
}
