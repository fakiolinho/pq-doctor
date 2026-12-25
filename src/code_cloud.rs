//! Cloud deployment-config checks for `pq-doctor code`.
//!
//! Static, block-aware checks of Terraform, CloudFormation, Kubernetes and
//! Helm configs for TLS and storage-encryption settings that correspond to
//! the runtime `cloud` inventory. Source/config evidence only: provider
//! defaults and deployed settings are inferred, never verified here.

use std::collections::BTreeSet;

use crate::code::{strip_hash_comment, strip_line_comment};
use crate::code_data::Grade;
use crate::heal::{Remedy, Step};
use crate::report::{Finding, Item, Status};

const MAX_ISSUES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Issue {
    pub path: String,
    pub line: usize,
    pub label: String,
    pub grade: Grade,
    pub detail: String,
}

impl Issue {
    fn name(&self) -> String {
        if self.line == 0 {
            self.path.clone()
        } else {
            format!("{}:{}", self.path, self.line)
        }
    }
}

#[derive(Debug, Clone)]
struct PendingS3 {
    path: String,
    line: usize,
    address: String,
}

#[derive(Debug, Default)]
pub(crate) struct Inventory {
    pub tls: Vec<Issue>,
    pub storage: Vec<Issue>,
    s3_pending: Vec<PendingS3>,
    s3_encrypted: BTreeSet<String>,
}

impl Inventory {
    fn push_tls(&mut self, issue: Issue) {
        if self.tls.len() < MAX_ISSUES {
            self.tls.push(issue);
        }
    }

    fn push_storage(&mut self, issue: Issue) {
        if self.storage.len() < MAX_ISSUES {
            self.storage.push(issue);
        }
    }

    /// Resolve S3 buckets that are encrypted by a separate Terraform resource.
    pub(crate) fn finish(&mut self) {
        let pending = std::mem::take(&mut self.s3_pending);
        for p in pending {
            let name = p
                .address
                .strip_prefix("aws_s3_bucket.")
                .unwrap_or(&p.address)
                .to_string();
            if self.s3_encrypted.contains(&name) {
                continue;
            }
            self.push_storage(Issue {
                path: p.path,
                line: p.line,
                label: format!("{} has no explicit server-side encryption configuration", p.address),
                grade: Grade::Info,
                detail: format!(
                    "{} has no inline server_side_encryption_configuration and no separate aws_s3_bucket_server_side_encryption_configuration resource was found for it; AWS applies SSE-S3 (AES-256) by default to new objects since January 2023 (inferred); configure SSE-S3 or SSE-KMS explicitly to pin the setting and verify the bucket policy",
                    p.address
                ),
            });
        }
    }
}

fn issue(path: &str, line: usize, label: &str, grade: Grade, detail: &str) -> Issue {
    Issue {
        path: path.to_string(),
        line,
        label: label.to_string(),
        grade,
        detail: detail.to_string(),
    }
}

fn unquote(s: &str) -> String {
    let t = s.trim().trim_end_matches(',').trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn is_false(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "false" | "\"false\"" | "'false'" | "0" | "off"
    )
}

fn is_true(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "true" | "\"true\"" | "'true'" | "1" | "on"
    )
}

/// Scan one config file for cloud deployment TLS/storage checks.
pub(crate) fn scan_file(rel: &str, text: &str, lower: &str, inv: &mut Inventory) {
    if lower.ends_with(".tf") {
        scan_terraform(rel, text, inv);
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json") {
        if crate::code::is_cloudformation_template(text) {
            if lower.ends_with(".json") {
                scan_cfn_json(rel, text, inv);
            } else {
                scan_cfn_yaml(rel, text, inv);
            }
        } else if crate::code::is_k8s_manifest(text) {
            scan_k8s(rel, text, inv);
        } else if crate::code::is_helm_values(lower) {
            scan_helm_values(rel, text, inv);
        }
    }
}

// ---------------------------------------------------------------------------
// Terraform
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TfResource {
    rtype: String,
    name: String,
    line: usize,
    body: Vec<(usize, String)>,
}

fn strip_tf_lines(text: &str) -> Vec<(usize, String)> {
    let mut in_block = false;
    let mut lines = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let unblocked = crate::code_crypto::strip_block_comments(raw, &mut in_block);
        let no_slash = strip_line_comment(&unblocked);
        let line = strip_hash_comment(no_slash);
        lines.push((i + 1, line.to_string()));
    }
    lines
}

fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut in_str = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn parse_tf_resource_header(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("resource")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start().strip_prefix('"')?;
    let (rtype, rest) = rest.split_once('"')?;
    let rest = rest.trim_start().strip_prefix('"')?;
    let (name, _) = rest.split_once('"')?;
    Some((rtype.to_ascii_lowercase(), name.to_string()))
}

fn terraform_resources(text: &str) -> Vec<TfResource> {
    let lines = strip_tf_lines(text);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let (line_no, line) = &lines[i];
        let trimmed = line.trim();
        let Some((rtype, name)) = parse_tf_resource_header(trimmed) else {
            i += 1;
            continue;
        };
        let mut depth = brace_delta(trimmed);
        let mut body = Vec::new();
        if depth == 0 && trimmed.contains('{') {
            if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}')) {
                if close > open {
                    let inner = trimmed[open + 1..close].trim();
                    if !inner.is_empty() {
                        body.push((*line_no, inner.to_string()));
                    }
                }
            }
            out.push(TfResource {
                rtype,
                name,
                line: *line_no,
                body,
            });
            i += 1;
            continue;
        }
        if depth == 0 {
            // Opening brace on a following line: find it, then scan the block.
            let mut j = i + 1;
            while j < lines.len() {
                let l = lines[j].1.trim();
                if l.is_empty() {
                    j += 1;
                    continue;
                }
                if l.contains('{') {
                    depth += brace_delta(l);
                    j += 1;
                    break;
                }
                break;
            }
            i = j;
            continue;
        }
        let mut j = i + 1;
        while j < lines.len() && depth > 0 {
            let (ln, l) = &lines[j];
            depth += brace_delta(l);
            if depth > 0 {
                body.push((*ln, l.clone()));
            }
            j += 1;
        }
        out.push(TfResource {
            rtype,
            name,
            line: *line_no,
            body,
        });
        i = j;
    }
    out
}

fn tf_assign(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
        return None;
    }
    let (k, v) = t.split_once('=')?;
    let key = k.trim();
    if key.is_empty() || key.contains(char::is_whitespace) || key.contains('"') {
        return None;
    }
    Some((key.to_ascii_lowercase(), unquote(v)))
}

fn tf_get(body: &[(usize, String)], key: &str) -> Option<(usize, String)> {
    for (line, text) in body {
        if let Some((k, v)) = tf_assign(text) {
            if k == key {
                return Some((*line, v));
            }
        }
    }
    None
}

fn tf_has(body: &[(usize, String)], key: &str) -> bool {
    tf_get(body, key).is_some()
}

fn collect_s3_refs(value: &str, out: &mut BTreeSet<String>) {
    let mut rest = value;
    while let Some(pos) = rest.find("aws_s3_bucket.") {
        rest = &rest[pos + "aws_s3_bucket.".len()..];
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !token.is_empty() {
            out.insert(token);
        }
    }
    let mut rest = value;
    while let Some(pos) = rest.find("aws_s3_bucket[\"") {
        rest = &rest[pos + "aws_s3_bucket[\"".len()..];
        if let Some(end) = rest.find('"') {
            let token = &rest[..end];
            if !token.is_empty() {
                out.insert(token.to_string());
            }
            rest = &rest[end + 1..];
        }
    }
}

fn nested_tf_blocks(
    body: &[(usize, String)],
    names: &[&str],
) -> Vec<(usize, Vec<(usize, String)>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let (line_no, line) = &body[i];
        let t = line.trim();
        let l = t.to_ascii_lowercase();
        if names.iter().any(|n| l.starts_with(n)) && t.contains('{') {
            let mut depth = brace_delta(t);
            let mut inner = Vec::new();
            i += 1;
            while i < body.len() && depth > 0 {
                let (ln, l) = &body[i];
                depth += brace_delta(l);
                if depth > 0 {
                    inner.push((*ln, l.clone()));
                }
                i += 1;
            }
            out.push((*line_no, inner));
        } else {
            i += 1;
        }
    }
    out
}

fn scan_terraform(rel: &str, text: &str, inv: &mut Inventory) {
    for res in terraform_resources(text) {
        match res.rtype.as_str() {
            "aws_cloudfront_distribution" => scan_tf_cloudfront(rel, &res, inv),
            "aws_lb_listener" | "aws_alb_listener" => scan_tf_lb_listener(rel, &res, inv),
            "aws_db_instance" | "aws_rds_cluster" => {
                if !tf_has(&res.body, "storage_encrypted") {
                    inv.push_storage(issue(
                        rel,
                        res.line,
                        &format!("{} has no storage_encrypted setting", res.rtype),
                        Grade::NotPq,
                        &format!(
                            "{} {} does not set storage_encrypted; RDS defaults to unencrypted storage unless created from an encrypted snapshot (inferred); set storage_encrypted = true with a symmetric KMS key (AES-256)",
                            res.rtype, res.name
                        ),
                    ));
                }
            }
            "aws_ebs_volume" => {
                if !tf_has(&res.body, "encrypted") {
                    inv.push_storage(issue(
                        rel,
                        res.line,
                        "aws_ebs_volume has no encrypted setting",
                        Grade::NotPq,
                        &format!(
                            "aws_ebs_volume {} does not set encrypted; EBS defaults to unencrypted volumes unless account-level EBS default encryption is enabled (inferred); set encrypted = true with a symmetric KMS key",
                            res.name
                        ),
                    ));
                }
            }
            "aws_ebs_encryption_by_default" => match tf_get(&res.body, "enabled") {
                Some((_, v)) if !is_false(&v) => {}
                Some((line, _)) => inv.push_storage(issue(
                    rel,
                    line,
                    "EBS encryption by default disabled",
                    Grade::NotPq,
                    "aws_ebs_encryption_by_default sets enabled = false; new EBS volumes and snapshots are unencrypted unless launched with encryption; set enabled = true (inferred from config)",
                )),
                None => inv.push_storage(issue(
                    rel,
                    res.line,
                    "EBS encryption by default has no enabled setting",
                    Grade::NotPq,
                    "aws_ebs_encryption_by_default has no enabled setting; the default is disabled unless set to true (inferred); set enabled = true",
                )),
            },
            "aws_instance" => {
                for (line, nested) in nested_tf_blocks(
                    &res.body,
                    &["root_block_device", "ebs_block_device"],
                ) {
                    if !tf_has(&nested, "encrypted") {
                        inv.push_storage(issue(
                            rel,
                            line,
                            "EC2 block device has no encrypted setting",
                            Grade::NotPq,
                            &format!(
                                "aws_instance {} block device does not set encrypted; EBS volumes use the snapshot/account default and are unencrypted when that default is off (inferred); set encrypted = true with a symmetric KMS key",
                                res.name
                            ),
                        ));
                    }
                }
            }
            "aws_s3_bucket" => {
                let inline = res
                    .body
                    .iter()
                    .any(|(_, l)| l.to_ascii_lowercase().contains("server_side_encryption_configuration"));
                if !inline && inv.s3_pending.len() < MAX_ISSUES {
                    inv.s3_pending.push(PendingS3 {
                        path: rel.to_string(),
                        line: res.line,
                        address: format!("aws_s3_bucket.{}", res.name),
                    });
                }
            }
            "aws_s3_bucket_server_side_encryption_configuration" => {
                if let Some((_, v)) = tf_get(&res.body, "bucket") {
                    collect_s3_refs(&v, &mut inv.s3_encrypted);
                }
            }
            _ => {}
        }
    }
}

fn scan_tf_cloudfront(rel: &str, res: &TfResource, inv: &mut Inventory) {
    for (line, text) in &res.body {
        let Some((key, value)) = tf_assign(text) else {
            continue;
        };
        let v = value.to_ascii_lowercase();
        match key.as_str() {
            "viewer_protocol_policy" => match v.as_str() {
                "allow-all" => inv.push_tls(issue(
                    rel,
                    *line,
                    "CloudFront viewer_protocol_policy allow-all",
                    Grade::Partial,
                    "CloudFront cache behavior allows plain HTTP as well as HTTPS; set viewer_protocol_policy = \"redirect-to-https\" or \"https-only\" (inferred from config; CloudFront offers hybrid ML-KEM on TLS 1.3)",
                )),
                "http-only" => inv.push_tls(issue(
                    rel,
                    *line,
                    "CloudFront viewer_protocol_policy http-only",
                    Grade::NotPq,
                    "CloudFront cache behavior serves viewers plain HTTP only; set viewer_protocol_policy = \"redirect-to-https\" or \"https-only\"",
                )),
                _ => {}
            },
            "origin_protocol_policy" if v == "http-only" => inv.push_tls(issue(
                rel,
                *line,
                "CloudFront origin_protocol_policy http-only",
                Grade::NotPq,
                "CloudFront sends viewer traffic to the origin without TLS; use \"https-only\" (or \"match-viewer\" only when viewers are HTTPS-only) (inferred from config)",
            )),
            "minimum_protocol_version" => cloudfront_min_version(rel, *line, &v, inv),
            _ => {}
        }
    }
}

fn cloudfront_min_version(rel: &str, line: usize, v: &str, inv: &mut Inventory) {
    let legacy_weak = ["sslv3", "tlsv1", "tlsv1_2016", "tlsv1.1_2016"];
    let older_12 = ["tlsv1.2_2018", "tlsv1.2_2019"];
    if legacy_weak.contains(&v) {
        inv.push_tls(issue(
            rel,
            line,
            &format!("CloudFront minimum_protocol_version {v}"),
            Grade::NotPq,
            &format!(
                "minimum_protocol_version {v} allows TLS 1.1 or older and obsolete cipher suites; use TLSv1.2_2021 or newer (inferred from CloudFront's security policy table; source config only)"
            ),
        ));
    } else if older_12.contains(&v) {
        inv.push_tls(issue(
            rel,
            line,
            &format!("CloudFront minimum_protocol_version {v}"),
            Grade::Partial,
            &format!(
                "minimum_protocol_version {v} is an older TLS 1.2 policy that still allows legacy cipher suites; prefer TLSv1.2_2021 or TLSv1.3_2025 so TLS 1.3 with CloudFront's hybrid ML-KEM is preferred (inferred from CloudFront's security policy table)"
            ),
        ));
    }
}

fn scan_tf_lb_listener(rel: &str, res: &TfResource, inv: &mut Inventory) {
    let Some((proto_line, proto)) = tf_get(&res.body, "protocol") else {
        return;
    };
    let p = proto.to_ascii_lowercase();
    if p == "http" {
        inv.push_tls(issue(
            rel,
            proto_line,
            "ALB/NLB listener protocol HTTP",
            Grade::NotPq,
            &format!(
                "{} {} uses a plaintext HTTP listener; use HTTPS or TLS with a post-quantum SSL policy (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 or a CNSA 2.0 policy under --profile cnsa2) (inferred from config)",
                res.rtype, res.name
            ),
        ));
    } else if (p == "https" || p == "tls") && !tf_has(&res.body, "ssl_policy") {
        inv.push_tls(issue(
            rel,
            proto_line,
            "ALB/NLB HTTPS/TLS listener has no ssl_policy",
            Grade::NotPq,
            &format!(
                "{} {} sets protocol = {proto} without ssl_policy; the service/CLI default is ELBSecurityPolicy-2016-08, which is classical (inferred); set ssl_policy to a TLS 1.3 PQ policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                res.rtype, res.name
            ),
        ));
    }
}

// ---------------------------------------------------------------------------
// CloudFormation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CfnLine {
    line: usize,
    indent: usize,
    raw: String,
}

fn yaml_lines(text: &str) -> Vec<CfnLine> {
    let mut in_block = false;
    let mut lines = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let unblocked = crate::code_crypto::strip_block_comments(raw, &mut in_block);
        let no_hash = strip_hash_comment(&unblocked);
        let trimmed = no_hash.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = no_hash
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .count();
        lines.push(CfnLine {
            line: i + 1,
            indent,
            raw: no_hash.trim_end().to_string(),
        });
    }
    lines
}

fn yaml_kv(raw: &str) -> Option<(String, String)> {
    let t = raw.trim();
    let t = t.strip_prefix("- ").unwrap_or(t).trim();
    if t.starts_with('#') {
        return None;
    }
    let (k, v) = t.split_once(':')?;
    let key = unquote(k).trim().to_ascii_lowercase();
    if key.is_empty() || key.contains(char::is_whitespace) {
        return None;
    }
    Some((key, unquote(v)))
}

#[derive(Debug)]
struct CfnResource {
    logical: String,
    rtype: String,
    line: usize,
    body: Vec<CfnLine>,
}

impl CfnResource {
    fn all(&self, key: &str) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        for l in &self.body {
            if let Some((k, v)) = yaml_kv(&l.raw) {
                if k == key {
                    out.push((l.line, v));
                }
            }
        }
        out
    }

    fn has(&self, key: &str) -> bool {
        !self.all(key).is_empty()
    }
}

fn cfn_resources_yaml(lines: &[CfnLine]) -> Vec<CfnResource> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some((k, v)) = yaml_kv(&lines[i].raw) {
            if k == "type" && v.starts_with("AWS::") {
                let type_indent = lines[i].indent;
                let mut start = i;
                let mut j = i;
                while j > 0 {
                    j -= 1;
                    if lines[j].indent < type_indent {
                        start = j;
                        break;
                    }
                }
                let block_indent = lines[start].indent;
                let logical = yaml_kv(&lines[start].raw)
                    .map(|(_, v)| v)
                    .unwrap_or_else(|| format!("Resource{}", lines[start].line));
                let mut end = i + 1;
                while end < lines.len() && lines[end].indent > block_indent {
                    end += 1;
                }
                let body = lines[start..end].to_vec();
                out.push(CfnResource {
                    logical,
                    rtype: v.to_string(),
                    line: lines[i].line,
                    body,
                });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn scan_cfn_yaml(rel: &str, text: &str, inv: &mut Inventory) {
    let lines = yaml_lines(text);
    for res in cfn_resources_yaml(&lines) {
        scan_cfn_resource(rel, &res, inv);
    }
}

fn scan_cfn_resource(rel: &str, res: &CfnResource, inv: &mut Inventory) {
    match res.rtype.as_str() {
        "AWS::ElasticLoadBalancingV2::Listener" => {
            let protocols = res.all("protocol");
            let Some((proto_line, proto)) = protocols.first() else {
                return;
            };
            let p = proto.to_ascii_lowercase();
            if p == "http" {
                inv.push_tls(issue(
                    rel,
                    *proto_line,
                    "ALB/NLB listener protocol HTTP",
                    Grade::NotPq,
                    &format!(
                        "CloudFormation listener {} uses a plaintext HTTP protocol; use HTTPS or TLS with a post-quantum SslPolicy (inferred from config)",
                        res.logical
                    ),
                ));
            } else if (p == "https" || p == "tls") && !res.has("sslpolicy") {
                inv.push_tls(issue(
                    rel,
                    *proto_line,
                    "ALB/NLB HTTPS/TLS listener has no SslPolicy",
                    Grade::NotPq,
                    &format!(
                        "CloudFormation listener {} sets Protocol: {proto} without SslPolicy; CloudFormation/CLI default to ELBSecurityPolicy-2016-08, which is classical (inferred); set SslPolicy to a TLS 1.3 PQ policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                        res.logical
                    ),
                ));
            }
        }
        "AWS::CloudFront::Distribution" => {
            for (line, v) in res.all("viewerprotocolpolicy") {
                match v.to_ascii_lowercase().as_str() {
                    "allow-all" => inv.push_tls(issue(
                        rel,
                        line,
                        "CloudFront ViewerProtocolPolicy allow-all",
                        Grade::Partial,
                        "CloudFront cache behavior allows plain HTTP as well as HTTPS; set ViewerProtocolPolicy to redirect-to-https or https-only (inferred from config; CloudFront offers hybrid ML-KEM on TLS 1.3)",
                    )),
                    "http-only" => inv.push_tls(issue(
                        rel,
                        line,
                        "CloudFront ViewerProtocolPolicy http-only",
                        Grade::NotPq,
                        "CloudFront cache behavior serves viewers plain HTTP only; set ViewerProtocolPolicy to redirect-to-https or https-only",
                    )),
                    _ => {}
                }
            }
            for (line, v) in res.all("originprotocolpolicy") {
                if v.eq_ignore_ascii_case("http-only") {
                    inv.push_tls(issue(
                        rel,
                        line,
                        "CloudFront OriginProtocolPolicy http-only",
                        Grade::NotPq,
                        "CloudFront sends viewer traffic to the origin without TLS; use https-only (inferred from config)",
                    ));
                }
            }
            for (line, v) in res.all("minimumprotocolversion") {
                cloudfront_min_version(rel, line, &v.to_ascii_lowercase(), inv);
            }
        }
        "AWS::S3::Bucket" => {
            if !res.has("bucketencryption") {
                inv.push_storage(issue(
                    rel,
                    res.line,
                    "S3 bucket has no BucketEncryption property",
                    Grade::Info,
                    &format!(
                        "CloudFormation bucket {} has no BucketEncryption property; AWS applies SSE-S3 (AES-256) by default to new objects since January 2023 (inferred); add BucketEncryption (SSE-S3 or SSE-KMS) explicitly to pin the setting and verify the bucket policy",
                        res.logical
                    ),
                ));
            }
        }
        "AWS::RDS::DBInstance" | "AWS::RDS::DBCluster" => {
            if !res.has("storageencrypted") {
                inv.push_storage(issue(
                    rel,
                    res.line,
                    &format!("{} has no StorageEncrypted property", res.rtype),
                    Grade::NotPq,
                    &format!(
                        "CloudFormation {} {} does not set StorageEncrypted; RDS defaults to unencrypted storage unless created from an encrypted snapshot (inferred); set StorageEncrypted: true with a symmetric KMS key (AES-256)",
                        res.rtype, res.logical
                    ),
                ));
            }
        }
        "AWS::EC2::Volume" if !res.has("encrypted") => {
            inv.push_storage(issue(
                rel,
                res.line,
                "AWS::EC2::Volume has no Encrypted property",
                Grade::NotPq,
                &format!(
                    "CloudFormation volume {} does not set Encrypted; EBS defaults to unencrypted volumes unless account-level EBS default encryption is enabled (inferred); set Encrypted: true with a symmetric KMS key",
                    res.logical
                ),
            ));
        }
        _ => {}
    }
}

fn scan_cfn_json(rel: &str, text: &str, inv: &mut Inventory) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let Some(resources) = v.get("Resources").and_then(serde_json::Value::as_object) else {
        return;
    };
    for (logical, r) in resources {
        let rtype = r
            .get("Type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let props = r
            .get("Properties")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        match rtype {
            "AWS::ElasticLoadBalancingV2::Listener" => {
                let proto = props
                    .get("Protocol")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let p = proto.to_ascii_lowercase();
                if p == "http" {
                    inv.push_tls(issue(
                        rel,
                        0,
                        "ALB/NLB listener protocol HTTP",
                        Grade::NotPq,
                        &format!(
                            "CloudFormation listener {logical} uses a plaintext HTTP protocol; use HTTPS or TLS with a post-quantum SslPolicy (inferred from config)"
                        ),
                    ));
                } else if (p == "https" || p == "tls") && props.get("SslPolicy").is_none() {
                    inv.push_tls(issue(
                        rel,
                        0,
                        "ALB/NLB HTTPS/TLS listener has no SslPolicy",
                        Grade::NotPq,
                        &format!(
                            "CloudFormation listener {logical} sets Protocol: {proto} without SslPolicy; CloudFormation/CLI default to ELBSecurityPolicy-2016-08, which is classical (inferred); set SslPolicy to a TLS 1.3 PQ policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
                        ),
                    ));
                }
            }
            "AWS::CloudFront::Distribution" => {
                let dc = props
                    .get("DistributionConfig")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                let mut behaviors = Vec::new();
                if let Some(b) = dc.get("DefaultCacheBehavior") {
                    behaviors.push(b);
                }
                if let Some(items) = dc
                    .pointer("/CacheBehaviors/Items")
                    .and_then(serde_json::Value::as_array)
                {
                    behaviors.extend(items.iter());
                }
                for b in behaviors {
                    match b
                        .get("ViewerProtocolPolicy")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "allow-all" => inv.push_tls(issue(
                            rel,
                            0,
                            "CloudFront ViewerProtocolPolicy allow-all",
                            Grade::Partial,
                            "CloudFront cache behavior allows plain HTTP as well as HTTPS; set ViewerProtocolPolicy to redirect-to-https or https-only (inferred from config; CloudFront offers hybrid ML-KEM on TLS 1.3)",
                        )),
                        "http-only" => inv.push_tls(issue(
                            rel,
                            0,
                            "CloudFront ViewerProtocolPolicy http-only",
                            Grade::NotPq,
                            "CloudFront cache behavior serves viewers plain HTTP only; set ViewerProtocolPolicy to redirect-to-https or https-only",
                        )),
                        _ => {}
                    }
                }
                if let Some(value) = dc
                    .pointer("/ViewerCertificate/MinimumProtocolVersion")
                    .and_then(serde_json::Value::as_str)
                {
                    cloudfront_min_version(rel, 0, &value.to_ascii_lowercase(), inv);
                }
                if let Some(items) = dc
                    .pointer("/Origins/Items")
                    .and_then(serde_json::Value::as_array)
                {
                    for origin in items {
                        if origin
                            .pointer("/CustomOriginConfig/OriginProtocolPolicy")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|p| p.eq_ignore_ascii_case("http-only"))
                        {
                            inv.push_tls(issue(
                                rel,
                                0,
                                "CloudFront OriginProtocolPolicy http-only",
                                Grade::NotPq,
                                "CloudFront sends viewer traffic to the origin without TLS; use https-only (inferred from config)",
                            ));
                        }
                    }
                }
            }
            "AWS::S3::Bucket" => {
                if props.get("BucketEncryption").is_none() {
                    inv.push_storage(issue(
                        rel,
                        0,
                        "S3 bucket has no BucketEncryption property",
                        Grade::Info,
                        &format!(
                            "CloudFormation bucket {logical} has no BucketEncryption property; AWS applies SSE-S3 (AES-256) by default to new objects since January 2023 (inferred); add BucketEncryption (SSE-S3 or SSE-KMS) explicitly to pin the setting and verify the bucket policy"
                        ),
                    ));
                }
            }
            "AWS::RDS::DBInstance" | "AWS::RDS::DBCluster" => {
                if props.get("StorageEncrypted").is_none() {
                    inv.push_storage(issue(
                        rel,
                        0,
                        &format!("{rtype} has no StorageEncrypted property"),
                        Grade::NotPq,
                        &format!(
                            "CloudFormation {rtype} {logical} does not set StorageEncrypted; RDS defaults to unencrypted storage unless created from an encrypted snapshot (inferred); set StorageEncrypted: true with a symmetric KMS key (AES-256)"
                        ),
                    ));
                }
            }
            "AWS::EC2::Volume" if props.get("Encrypted").is_none() => {
                inv.push_storage(issue(
                    rel,
                    0,
                    "AWS::EC2::Volume has no Encrypted property",
                    Grade::NotPq,
                    &format!(
                        "CloudFormation volume {logical} does not set Encrypted; EBS defaults to unencrypted volumes unless account-level EBS default encryption is enabled (inferred); set Encrypted: true with a symmetric KMS key"
                    ),
                ));
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Kubernetes and Helm
// ---------------------------------------------------------------------------

fn scan_k8s(rel: &str, text: &str, inv: &mut Inventory) {
    let lines = yaml_lines(text);
    let mut kind: Option<String> = None;
    let mut annotations_indent: Option<usize> = None;
    let mut has_tls = false;
    let mut doc_start = 0usize;
    for l in &lines {
        let trimmed = l.raw.trim();
        if trimmed == "---" || trimmed == "..." {
            finalize_k8s_doc(rel, kind.as_deref(), has_tls, doc_start, inv);
            kind = None;
            annotations_indent = None;
            has_tls = false;
            doc_start = 0;
            continue;
        }
        if doc_start == 0 {
            doc_start = l.line;
        }
        if annotations_indent.is_some_and(|ai| l.indent <= ai) {
            annotations_indent = None;
        }
        let Some((key, val)) = yaml_kv(&l.raw) else {
            continue;
        };
        if l.indent == 0 && key == "kind" {
            kind = Some(val.to_ascii_lowercase());
        }
        if key == "annotations" && val.trim().is_empty() {
            annotations_indent = Some(l.indent);
            continue;
        }
        if annotations_indent.is_some_and(|ai| l.indent > ai) {
            let k = key.to_ascii_lowercase();
            let norm: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if is_false(&val)
                && (norm.contains("sslredirect")
                    || k.contains("ssl-redirect")
                    || k.contains("ssl_redirect"))
            {
                inv.push_tls(issue(
                    rel,
                    l.line,
                    &format!("Kubernetes annotation {k} disables HTTPS redirect"),
                    Grade::NotPq,
                    "the ingress annotation disables HTTP→HTTPS redirect, so plaintext HTTP is served; set ssl-redirect/force-ssl-redirect to \"true\" and verify the ingress controller (inferred from config)",
                ));
            } else if is_true(&val)
                && (norm.contains("allowhttp")
                    || k.contains("allow-http")
                    || k.contains("allow_http"))
            {
                inv.push_tls(issue(
                    rel,
                    l.line,
                    &format!("Kubernetes annotation {k} allows plain HTTP"),
                    Grade::NotPq,
                    "the ingress annotation allows plaintext HTTP; disable it and redirect HTTP to HTTPS (inferred from config)",
                ));
            }
        }
        if kind.as_deref() == Some("ingress")
            && key == "tls"
            && !val.trim().eq_ignore_ascii_case("[]")
        {
            has_tls = true;
        }
        if kind.as_deref() == Some("gateway")
            && key == "protocol"
            && val.eq_ignore_ascii_case("http")
        {
            inv.push_tls(issue(
                rel,
                l.line,
                "Gateway listener protocol HTTP",
                Grade::NotPq,
                "Gateway API listener uses protocol HTTP (plaintext); use HTTPS with TLS certificateRefs (inferred from config)",
            ));
        }
    }
    finalize_k8s_doc(rel, kind.as_deref(), has_tls, doc_start, inv);
}

fn finalize_k8s_doc(
    rel: &str,
    kind: Option<&str>,
    has_tls: bool,
    line: usize,
    inv: &mut Inventory,
) {
    if kind == Some("ingress") && !has_tls {
        inv.push_tls(issue(
            rel,
            line,
            "Ingress has no spec.tls entries",
            Grade::Info,
            "no tls: hosts/secretName found in this Ingress; if TLS is not terminated by an external load balancer/CDN, traffic is plaintext HTTP; add spec.tls or document external TLS termination (inferred from config)",
        ));
    }
}

fn scan_helm_values(rel: &str, text: &str, inv: &mut Inventory) {
    let lines = yaml_lines(text);
    let mut stack: Vec<(usize, String)> = Vec::new();
    for l in &lines {
        let mut indent = l.indent;
        let trimmed = l.raw.trim();
        let list_item = trimmed.starts_with("- ");
        if list_item {
            indent += 2;
        }
        while stack.last().is_some_and(|(i, _)| *i >= indent) {
            stack.pop();
        }
        let Some((key, val)) = yaml_kv(&l.raw) else {
            continue;
        };
        let key_l = key.to_ascii_lowercase();
        let norm: String = key_l
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let parents: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
        let under_ingress = parents
            .iter()
            .any(|p| *p == "ingress" || p.ends_with("ingress"));
        if is_false(&val)
            && (norm.contains("sslredirect")
                || norm.contains("forcesslredirect")
                || key_l.contains("ssl-redirect")
                || key_l.contains("ssl_redirect"))
        {
            inv.push_tls(issue(
                rel,
                l.line,
                &format!("Helm values set {key} to false"),
                Grade::NotPq,
                "Helm values disable HTTPS redirect (sslRedirect/ssl-redirect: false), so plaintext HTTP is allowed; enable the TLS redirect and add TLS hosts/secretName (inferred from values; deployment not verified)",
            ));
        } else if is_true(&val)
            && (norm.contains("allowhttp")
                || key_l.contains("allow-http")
                || key_l.contains("allow_http"))
        {
            inv.push_tls(issue(
                rel,
                l.line,
                &format!("Helm values set {key} to true"),
                Grade::NotPq,
                "Helm values allow plaintext HTTP on the ingress; disable HTTP and redirect to HTTPS (inferred from values; deployment not verified)",
            ));
        }
        if under_ingress && key_l == "tls" {
            let v = val.trim().to_ascii_lowercase();
            if is_false(&val) || v == "[]" || v == "null" || v == "~" {
                inv.push_tls(issue(
                    rel,
                    l.line,
                    "Helm values disable ingress TLS",
                    Grade::NotPq,
                    "Helm values set ingress.tls to false or empty; no TLS hosts/secretName are configured for the ingress; enable TLS or confirm TLS terminates at an external load balancer/CDN (inferred from values; deployment not verified)",
                ));
            }
        }
        if under_ingress
            && norm == "enabled"
            && parents.last().is_some_and(|p| *p == "tls")
            && is_false(&val)
        {
            inv.push_tls(issue(
                rel,
                l.line,
                "Helm values disable ingress TLS (tls.enabled = false)",
                Grade::NotPq,
                "Helm values disable ingress TLS via tls.enabled = false; enable TLS or confirm TLS terminates at an external load balancer/CDN (inferred from values; deployment not verified)",
            ));
        }
        if !key_l.is_empty() {
            stack.push((indent, key_l));
        }
    }
}

// ---------------------------------------------------------------------------
// Report rows
// ---------------------------------------------------------------------------

fn aggregate(issues: &[Issue]) -> Status {
    let count = |g: Grade| issues.iter().filter(|i| i.grade == g).count();
    let pq = count(Grade::Pq);
    let partial = count(Grade::Partial);
    let not_pq = count(Grade::NotPq);
    if pq == 0 && partial == 0 && not_pq == 0 {
        Status::Info
    } else if pq > 0 && partial == 0 && not_pq == 0 {
        Status::Pq
    } else if pq == 0 && partial == 0 && not_pq > 0 {
        Status::NotPq
    } else {
        Status::Partial
    }
}

fn summary(issues: &[Issue]) -> String {
    let mut groups: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for i in issues {
        *groups
            .entry(format!("{} ({})", i.label, i.grade.id()))
            .or_default() += 1;
    }
    groups
        .into_iter()
        .map(|(label, n)| {
            if n == 1 {
                label
            } else {
                format!("{n} {label}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn sorted(mut issues: Vec<Issue>) -> Vec<Issue> {
    issues.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.label.cmp(&b.label))
    });
    issues
}

pub(crate) fn cloud_tls_row(inv: &Inventory) -> Option<Finding> {
    if inv.tls.is_empty() {
        return None;
    }
    let issues = sorted(inv.tls.clone());
    let status = aggregate(&issues);
    let detail = format!(
        "{} cloud deployment TLS risk(s): {}. Static deployment-config evidence only (inferred from source): the deployed listeners, CloudFront distributions, gateways and ingress controllers are not verified; confirm with `pq-doctor cloud aws --online`, `pq-doctor k8s` or `pq-doctor probe`.",
        issues.len(),
        summary(&issues)
    );
    let items: Vec<Item> = issues
        .iter()
        .take(MAX_ISSUES)
        .map(|i| Item {
            name: i.name(),
            status: Some(i.grade.status()),
            detail: format!("{} — {}", i.label, i.detail),
        })
        .collect();
    let fix = remedy(
        "Cloud deployment config leaves TLS endpoints plaintext, uses legacy TLS policies, or disables HTTPS redirects, so those resources cannot rely on TLS 1.3 with hybrid ML-KEM.",
        vec![
            step("ALB/NLB HTTPS or TLS listeners: set ssl_policy/SslPolicy to a post-quantum policy such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (or a CNSA 2.0 policy under --profile cnsa2); do not omit it because the service default ELBSecurityPolicy-2016-08 is classical."),
            step("CloudFront: set every cache behavior viewer_protocol_policy/ViewerProtocolPolicy to redirect-to-https or https-only, use https-only origins where possible, and raise minimum_protocol_version/MinimumProtocolVersion to TLSv1.2_2021 or newer."),
            step("Kubernetes/Helm/Gateway: enable ingress TLS and ssl-redirect/force-ssl-redirect, remove allow-http, add spec.tls hosts/secretName or use HTTPS Gateway listeners, and remove ssl_protocols/group pins (see code-deploy-tls)."),
            step("Re-run pq-doctor code and verify the deployed resources with `pq-doctor cloud aws --online`, `pq-doctor k8s` or `pq-doctor probe`."),
            code("Re-scan the source after changes:", "pq-doctor code . --fix"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("Cloud deployment TLS configuration", status, detail)
        .with_check("code-cloud-tls")
        .with_items(items);
    if status != Status::Pq {
        f.fix = Some(fix);
    }
    Some(f)
}

pub(crate) fn cloud_storage_row(inv: &Inventory) -> Option<Finding> {
    if inv.storage.is_empty() {
        return None;
    }
    let issues = sorted(inv.storage.clone());
    let status = aggregate(&issues);
    let detail = format!(
        "{} cloud storage/KMS config risk(s): {}. Static deployment-config evidence only (inferred from config): deployed storage encryption and key specs are not verified; confirm with `pq-doctor cloud aws --online`, `pq-doctor keys` or provider tooling.",
        issues.len(),
        summary(&issues)
    );
    let items: Vec<Item> = issues
        .iter()
        .take(MAX_ISSUES)
        .map(|i| Item {
            name: i.name(),
            status: Some(i.grade.status()),
            detail: format!("{} — {}", i.label, i.detail),
        })
        .collect();
    let fix = remedy(
        "Cloud deployment config omits storage encryption settings whose provider defaults leave storage unencrypted, or relies on S3 defaults without an explicit bucket encryption configuration.",
        vec![
            step("RDS instances/clusters: set storage_encrypted/StorageEncrypted = true with a symmetric KMS key (AES-256); create an encrypted snapshot and restore existing unencrypted instances."),
            step("EBS volumes and EC2 block devices: set encrypted/Encrypted = true with a symmetric KMS key and enable aws_ebs_encryption_by_default; copy existing snapshots with encryption."),
            step("S3 buckets: configure explicit server_side_encryption_configuration/BucketEncryption (SSE-S3 AES-256 or SSE-KMS with a symmetric key) and verify the bucket policy instead of relying only on the service default."),
            step("KMS: use SYMMETRIC_DEFAULT/AES-256 or ML-DSA/ML-KEM/SLH-DSA key specs where supported; avoid classical RSA/ECC keys for encryption at rest (see code-key-custody)."),
            step("Re-run pq-doctor code and verify the deployed resources with `pq-doctor cloud aws --online` or provider tooling."),
            code("Re-scan the source after changes:", "pq-doctor code . --fix"),
        ],
        "pq-doctor code . --strict",
    );
    let mut f = Finding::new("Cloud storage encryption config", status, detail)
        .with_check("code-cloud-storage")
        .with_items(items);
    if status != Status::Pq {
        f.fix = Some(fix);
    }
    Some(f)
}

fn remedy(summary: &str, steps: Vec<Step>, verify: &str) -> Remedy {
    Remedy {
        summary: summary.to_string(),
        steps,
        verify: Some(verify.to_string()),
    }
}

fn step(text: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: None,
    }
}

fn code(text: impl Into<String>, code: impl Into<String>) -> Step {
    Step {
        text: text.into(),
        code: Some(code.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(rel: &str, body: &str) -> Inventory {
        let mut inv = Inventory::default();
        scan_file(rel, body, &rel.to_ascii_lowercase(), &mut inv);
        inv.finish();
        inv
    }

    #[test]
    fn flags_terraform_cloudfront_alb_storage_defaults() {
        let inv = scan(
            "infra/main.tf",
            r#"
resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
  origin {
    origin_protocol_policy = "http-only"
  }
}
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
}
resource "aws_lb_listener" "http" {
  protocol = "HTTP"
}
resource "aws_db_instance" "db" {}
resource "aws_ebs_volume" "vol" {}
resource "aws_ebs_encryption_by_default" "ebs" {
  enabled = false
}
resource "aws_s3_bucket" "data" {}
"#,
        );
        let labels: Vec<_> = inv.tls.iter().map(|i| i.label.as_str()).collect();
        assert!(
            labels
                .iter()
                .any(|l| l.contains("viewer_protocol_policy allow-all")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("minimum_protocol_version")),
            "{labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("origin_protocol_policy")),
            "{labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("has no ssl_policy")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l == &"ALB/NLB listener protocol HTTP"),
            "{labels:?}"
        );
        assert_eq!(cloud_tls_row(&inv).unwrap().status, Status::Partial);
        let sl: Vec<_> = inv.storage.iter().map(|i| i.label.as_str()).collect();
        assert!(sl.iter().any(|l| l.contains("storage_encrypted")), "{sl:?}");
        assert!(sl.iter().any(|l| l.contains("aws_ebs_volume")), "{sl:?}");
        assert!(
            sl.iter().any(|l| l.contains("EBS encryption by default")),
            "{sl:?}"
        );
        assert!(
            sl.iter().any(|l| l.contains("server-side encryption")),
            "{sl:?}"
        );
        assert!(inv.storage.iter().any(|i| i.detail.contains("(inferred)")));
        assert_eq!(cloud_storage_row(&inv).unwrap().status, Status::NotPq);
    }

    #[test]
    fn s3_separate_encryption_resource_satisfies_bucket() {
        let inv = scan(
            "infra/main.tf",
            r#"
resource "aws_s3_bucket" "data" {}
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
}
"#,
        );
        assert!(inv.storage.is_empty(), "{:?}", inv.storage);
    }

    #[test]
    fn good_terraform_cloudfront_and_alb_have_no_issues() {
        let inv = scan(
            "infra/main.tf",
            r#"
resource "aws_cloudfront_distribution" "cdn" {
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
  viewer_certificate {
    minimum_protocol_version = "TLSv1.2_2021"
  }
  origin {
    origin_protocol_policy = "https-only"
  }
}
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
resource "aws_db_instance" "db" { storage_encrypted = true }
resource "aws_ebs_volume" "vol" { encrypted = true }
resource "aws_s3_bucket" "data" { server_side_encryption_configuration {} }
"#,
        );
        assert!(inv.tls.is_empty(), "{:?}", inv.tls);
        assert!(inv.storage.is_empty(), "{:?}", inv.storage);
    }

    #[test]
    fn flags_cloudformation_listener_cloudfront_and_rds_defaults() {
        let inv = scan(
            "infra/template.yaml",
            r#"AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
  Cdn:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        DefaultCacheBehavior:
          ViewerProtocolPolicy: allow-all
        ViewerCertificate:
          MinimumProtocolVersion: TLSv1
  Db:
    Type: AWS::RDS::DBCluster
    Properties:
      Engine: aurora-postgresql
  Volume:
    Type: AWS::EC2::Volume
    Properties:
      AvailabilityZone: us-east-1a
  Bucket:
    Type: AWS::S3::Bucket
"#,
        );
        let labels: Vec<_> = inv.tls.iter().map(|i| i.label.as_str()).collect();
        assert!(
            labels.iter().any(|l| l.contains("has no SslPolicy")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("ViewerProtocolPolicy allow-all")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("minimum_protocol_version")),
            "{labels:?}"
        );
        let sl: Vec<_> = inv.storage.iter().map(|i| i.label.as_str()).collect();
        assert!(sl.iter().any(|l| l.contains("StorageEncrypted")), "{sl:?}");
        assert!(sl.iter().any(|l| l.contains("Encrypted")), "{sl:?}");
        assert!(sl.iter().any(|l| l.contains("BucketEncryption")), "{sl:?}");
        assert!(inv.tls.iter().all(|i| i.line > 0));
    }

    #[test]
    fn flags_kubernetes_and_helm_tls_gaps() {
        let inv = scan(
            "k8s/ingress.yaml",
            r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "false"
    kubernetes.io/ingress.allow-http: "true"
spec:
  rules: []
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: good
spec:
  tls:
    - hosts: [example.com]
  rules: []
"#,
        );
        let labels: Vec<_> = inv.tls.iter().map(|i| i.label.as_str()).collect();
        assert!(
            labels.iter().any(|l| l.contains("ssl-redirect")),
            "{labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("allow-http")),
            "{labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("no spec.tls")),
            "{labels:?}"
        );
        let no_tls: Vec<_> = inv
            .tls
            .iter()
            .filter(|i| i.label.contains("no spec.tls"))
            .collect();
        assert_eq!(no_tls.len(), 1, "{no_tls:?}");
        assert_eq!(no_tls[0].grade, Grade::Info);

        let helm = scan(
            "chart/values.yaml",
            r#"ingress:
  enabled: true
  tls: []
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "false"
  sslRedirect: false
"#,
        );
        assert!(
            helm.tls
                .iter()
                .filter(|i| i.label.contains("TLS") || i.label.contains("ssl"))
                .count()
                >= 3,
            "{:?}",
            helm.tls
        );
        let helm_nested = scan(
            "chart/values.yaml",
            "ingress:\n  tls:\n    enabled: false\n",
        );
        assert!(
            helm_nested
                .tls
                .iter()
                .any(|i| i.label.contains("tls.enabled = false")),
            "{:?}",
            helm_nested.tls
        );
    }

    #[test]
    fn flags_cloudformation_json_before_deploy() {
        let inv = scan(
            "infra/template.json",
            r#"{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "Listener": {
      "Type": "AWS::ElasticLoadBalancingV2::Listener",
      "Properties": { "Protocol": "HTTPS" }
    },
    "Db": {
      "Type": "AWS::RDS::DBInstance",
      "Properties": { "Engine": "postgres" }
    },
    "Cdn": {
      "Type": "AWS::CloudFront::Distribution",
      "Properties": {
        "DistributionConfig": {
          "DefaultCacheBehavior": { "ViewerProtocolPolicy": "http-only" },
          "ViewerCertificate": { "MinimumProtocolVersion": "TLSv1.2_2019" }
        }
      }
    }
  }
}"#,
        );
        let labels: Vec<_> = inv.tls.iter().map(|i| i.label.as_str()).collect();
        assert!(
            labels.iter().any(|l| l.contains("has no SslPolicy")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("ViewerProtocolPolicy http-only")),
            "{labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("minimum_protocol_version")),
            "{labels:?}"
        );
        assert!(
            inv.storage
                .iter()
                .any(|i| i.label.contains("StorageEncrypted")),
            "{:?}",
            inv.storage
        );
    }

    #[test]
    fn good_kubernetes_and_helm_have_no_tls_issues() {
        let inv = scan(
            "k8s/good.yaml",
            r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
spec:
  tls:
    - hosts: [example.com]
      secretName: tls
  rules: []
"#,
        );
        assert!(inv.tls.is_empty(), "{:?}", inv.tls);
        let helm = scan(
            "chart/values.yaml",
            r#"ingress:
  enabled: true
  tls:
    - secretName: tls
      hosts: [example.com]
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
"#,
        );
        assert!(helm.tls.is_empty(), "{:?}", helm.tls);
    }

    #[test]
    fn ignores_variables_and_unknown_values() {
        let inv = scan(
            "infra/main.tf",
            r#"
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = var.min_tls
  }
}
resource "aws_lb_listener" "https" {
  protocol = var.protocol
}
"#,
        );
        assert!(inv.tls.is_empty(), "{:?}", inv.tls);
        assert!(inv.storage.is_empty(), "{:?}", inv.storage);
    }
}
