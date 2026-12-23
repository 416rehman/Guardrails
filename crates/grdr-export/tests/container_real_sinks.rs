// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "../../grdr-integrations/tests/support/containers.rs"]
mod containers;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use grdr_egress::{DeliveryOutcome, EgressError, EgressPolicy, OrgEgressSettings};
use grdr_export::sinks::{
    HttpExportConfig, OtlpWireFormat, deliver_elastic_bulk, deliver_http_post, deliver_otlp_http,
    deliver_s3_sigv4_put,
};
use grdr_export::{
    AwsSigV4Credentials, ExportError, ExportFormat, RedactionPolicy, build_stream_envelope,
    deliver_syslog_rfc5425, embedded_brand_identity, find_mapping_manifest, format_cef_line,
    format_elastic_bulk_ndjson, format_object_storage_key, format_receipt, format_syslog_message,
};
use grdr_model::{ActionClass, ControlPoint, DecisionReceipt, Mode, Verdict};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde_json::{Value, json};

use containers::{ContainerFile, ServiceSpec, acquire_managed, wait_http_ok, wait_http_responds};

const SEAWEED_S3_PORT: u16 = 8333;
const SEAWEED_MASTER_PORT: u16 = 9333;
const SEAWEED_FILER_PORT: u16 = 8888;
const SEAWEEDFS: ServiceSpec = ServiceSpec {
    name: "seaweedfs",
    image: "chrislusf/seaweedfs:4.56",
    entrypoint: None,
    ports: &[SEAWEED_S3_PORT, SEAWEED_MASTER_PORT, SEAWEED_FILER_PORT],
    env: &[],
    args: &[
        "server",
        "-s3",
        "-ip.bind=0.0.0.0",
        "-s3.config=/data/s3.json",
        "-s3.port.iceberg=0",
        "-s3.port.lance=0",
        "-volume.max=10",
    ],
};

const OTEL_HTTP_PORT: u16 = 4318;
const OTEL_CONFIG: &str = "\
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
    sampling_initial: 100
    sampling_thereafter: 1
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
";
const OTEL_COLLECTOR: ServiceSpec = ServiceSpec {
    name: "otelcol",
    image: "otel/opentelemetry-collector:0.166.0",
    entrypoint: None,
    ports: &[OTEL_HTTP_PORT],
    env: &[("OTEL_CONFIG", OTEL_CONFIG)],
    args: &["--config=env:OTEL_CONFIG"],
};

const SYSLOG_TLS_PORT: u16 = 6514;
const SYSLOG_OUTPUT_PATH: &str = "/var/log/grdr-syslog.log";
const SYSLOG_NG_CONF: &str = r#"@version: current

options {
    create-dirs(yes);
    flush-lines(1);
    keep-hostname(yes);
    use-dns(no);
};

source s_tls {
    syslog(
        ip(0.0.0.0)
        port(6514)
        transport("tls")
        tls(
            key-file("/etc/syslog-ng/server.key")
            cert-file("/etc/syslog-ng/server.crt")
            peer-verify(none)
        )
    );
};

destination d_file {
    file("/var/log/grdr-syslog.log"
        template("${ISODATE} ${HOST} ${PROGRAM} ${MSGID} ${SDATA} ${MSG}\n")
    );
};

log {
    source(s_tls);
    destination(d_file);
};
"#;
const SYSLOG_NG_STARTUP: &str = concat!(
    "set -eu\n",
    "umask 077\n",
    "cd /etc/syslog-ng\n",
    "valid_from=$(date -u -d '5 minutes ago' +%Y%m%d%H%M%SZ)\n",
    "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -not_before \"$valid_from\" -days 2 ",
    "-subj '/CN=Guardrails container test CA' -addext 'basicConstraints=critical,CA:TRUE' ",
    "-addext 'keyUsage=critical,keyCertSign' -keyout ca.key -out ca.crt\n",
    "openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc ",
    "-subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' ",
    "-addext 'extendedKeyUsage=serverAuth' -keyout server.key -out server.csr\n",
    "openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -copy_extensions copy ",
    "-not_before \"$valid_from\" -days 1 -out server.crt\n",
    "rm ca.key server.csr\n",
    "exec /usr/local/bin/entrypoint.sh --no-caps -f /etc/syslog-ng/syslog-ng.conf\n",
);
const SYSLOG_NG: ServiceSpec = ServiceSpec {
    name: "syslogng",
    image: "balabit/syslog-ng:4.13.0",
    entrypoint: Some("/bin/sh"),
    ports: &[SYSLOG_TLS_PORT],
    env: &[],
    args: &["-c", SYSLOG_NG_STARTUP],
};

const OPENSEARCH_PORT: u16 = 9200;
const OPENSEARCH: ServiceSpec = ServiceSpec {
    name: "opensearch",
    image: "opensearchproject/opensearch:3.10.1",
    entrypoint: None,
    ports: &[OPENSEARCH_PORT],
    env: &[
        ("discovery.type", "single-node"),
        ("node.store.allow_mmap", "false"),
        ("DISABLE_SECURITY_PLUGIN", "true"),
        ("DISABLE_INSTALL_DEMO_CONFIG", "true"),
        ("OPENSEARCH_JAVA_OPTS", "-Xms512m -Xmx512m"),
    ],
    args: &[],
};

const OBSERVE_TIMEOUT: Duration = Duration::from_secs(20);
const OBSERVE_POLL: Duration = Duration::from_millis(200);

fn loopback_policy() -> Result<EgressPolicy, EgressError> {
    EgressPolicy::for_org(&OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    })
}

fn local_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
}

fn http_config(endpoint_url: String) -> Result<HttpExportConfig, EgressError> {
    Ok(HttpExportConfig {
        endpoint_url,
        egress: loopback_policy()?,
        extra_headers: BTreeMap::new(),
    })
}

fn sample_receipt(receipt_id: &str, target: &str) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: receipt_id.to_owned(),
        attempt_id: format!("att-{receipt_id}"),
        session_id: "sess-it-1".to_owned(),
        device_id: "dev-it-1".to_owned(),
        agent_name: "Claude Code".to_owned(),
        action_class: ActionClass::NetRequest,
        control_point: ControlPoint::Proxy,
        target: target.to_owned(),
        verdict: Verdict::Deny,
        would_be: None,
        rule_id: Some("essentials.egress-secrets".to_owned()),
        pack_id: Some("pack-essentials".to_owned()),
        mode_applied: Some(Mode::Block),
        grant_id: None,
        response_action: None,
        reason: "Secret token blocked before egress".to_owned(),
        next_step: "Rotate credential".to_owned(),
        receipt_digest: "deadbeef".to_owned(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

fn current_amz_date() -> String {
    let dt = TimeZone::UTC.to_datetime(Timestamp::now());
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

async fn wait_seaweed_volume_ready(master_base: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let client = local_http_client().map_err(|e| e.to_string())?;
    let status_url = format!("{master_base}/dir/status");
    loop {
        if let Ok(resp) = client.get(&status_url).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
            && val
                .pointer("/Topology/Free")
                .and_then(Value::as_u64)
                .is_some_and(|free| free > 0)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("{status_url} did not report free volumes in time"));
        }
        tokio::time::sleep(OBSERVE_POLL).await;
    }
}

async fn wait_for_service_text(
    fetch: impl Fn() -> Result<String, String>,
    expected: &[&str],
) -> Result<String, String> {
    let deadline = Instant::now() + OBSERVE_TIMEOUT;
    let mut last;
    loop {
        match fetch() {
            Ok(text) => {
                if expected.iter().all(|needle| text.contains(needle)) {
                    return Ok(text);
                }
                last = text;
            }
            Err(err) => last = err,
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for {expected:?}; last output:\n{last}"
            ));
        }
        tokio::time::sleep(OBSERVE_POLL).await;
    }
}

#[tokio::test]
async fn s3_sigv4_put_uploads_to_seaweedfs_and_rejects_bad_signature() {
    let pid = std::process::id();
    let seaweed_id = format!("seaweed-local-{pid}");
    let seaweed_phrase = ["seaweed", "local", "sigv4", "check", &pid.to_string()].join("-");
    let bad_phrase = ["seaweed", "local", "sigv4", "mismatch", &pid.to_string()].join("-");
    let s3_config = json!({
        "identities": [{
            "name": "grdr-exporter",
            "credentials": [{
                "accessKey": &seaweed_id,
                "secretKey": &seaweed_phrase,
            }],
            "actions": ["Admin", "Read", "Write", "List", "Tagging"],
        }]
    })
    .to_string();
    let Some(service) = acquire_managed(
        &SEAWEEDFS,
        &[ContainerFile {
            container_path: "/data/s3.json",
            contents: s3_config.as_bytes(),
        }],
    )
    .expect("seaweedfs service") else {
        return;
    };

    let s3_addr = service.addr(SEAWEED_S3_PORT).expect("s3 port");
    let master_addr = service.addr(SEAWEED_MASTER_PORT).expect("master port");
    let filer_addr = service.addr(SEAWEED_FILER_PORT).expect("filer port");
    wait_http_ok(&format!("http://{master_addr}/cluster/status"))
        .await
        .expect("master cluster ready");
    wait_seaweed_volume_ready(&format!("http://{master_addr}"))
        .await
        .expect("seaweed volume ready");
    wait_http_ok(&format!("http://{filer_addr}/"))
        .await
        .expect("seaweed filer ready");
    let anon_status = wait_http_responds(&format!("http://{s3_addr}/"))
        .await
        .expect("s3 gateway responds");
    assert_eq!(
        anon_status, 403,
        "unauthenticated S3 root request must be rejected once s3.json is loaded"
    );

    let egress = loopback_policy().expect("loopback egress policy");
    let signing = AwsSigV4Credentials {
        access_key_id: seaweed_id,
        secret_access_key: seaweed_phrase,
        session_token: None,
        region: "us-east-1".to_owned(),
        service: "s3".to_owned(),
    };
    let amz_date = current_amz_date();

    let bucket_outcome = deliver_s3_sigv4_put(
        &format!("http://{s3_addr}/grdr-exports"),
        &egress,
        &signing,
        &amz_date,
        "application/octet-stream",
        Vec::new(),
    )
    .await
    .expect("create bucket");
    assert!(
        matches!(bucket_outcome, DeliveryOutcome::Delivered { .. }),
        "unexpected CreateBucket outcome: {bucket_outcome:?}"
    );

    let receipt = sample_receipt("rcpt-s3-1", "https://api.example.com/upload");
    let line = format_receipt(
        &receipt,
        ExportFormat::Ocsf19Jsonl,
        RedactionPolicy::StrictP8,
    )
    .expect("ocsf");
    let payload = format!("{line}\n").into_bytes();
    let key = format_object_storage_key(
        "org_default",
        "finding",
        "2026120200",
        None,
        "1-1",
        "ndjson",
    )
    .expect("object key");
    let object_path = format!("/grdr-exports/{key}");

    let put_outcome = deliver_s3_sigv4_put(
        &format!("http://{s3_addr}{object_path}"),
        &egress,
        &signing,
        &amz_date,
        "application/x-ndjson",
        payload.clone(),
    )
    .await
    .expect("put object");
    assert!(
        matches!(
            put_outcome,
            DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent,
            } if bytes_sent == payload.len()
        ),
        "unexpected PutObject outcome: {put_outcome:?}"
    );

    let mut bad_signing = signing.clone();
    bad_signing.secret_access_key = bad_phrase;
    let bad_outcome = deliver_s3_sigv4_put(
        &format!("http://{s3_addr}{object_path}"),
        &egress,
        &bad_signing,
        &amz_date,
        "application/x-ndjson",
        payload.clone(),
    )
    .await
    .expect("invalid sigv4 request completes with HTTP 403");
    assert!(
        matches!(
            bad_outcome,
            DeliveryOutcome::DeadLetter {
                http_status: 403,
                ..
            }
        ),
        "wrong SigV4 signature must be rejected with 403: {bad_outcome:?}"
    );

    let stored = local_http_client()
        .expect("local HTTP client")
        .get(format!("http://{filer_addr}/buckets{object_path}"))
        .send()
        .await
        .expect("read object from SeaweedFS filer")
        .error_for_status()
        .expect("object exists")
        .bytes()
        .await
        .expect("read object bytes");
    assert_eq!(stored.as_ref(), payload.as_slice());
}

#[tokio::test]
async fn otlp_http_json_and_protobuf_are_decoded_by_opentelemetry_collector() {
    let Some(service) = acquire_managed(&OTEL_COLLECTOR, &[]).expect("otelcol service") else {
        return;
    };
    let addr = service.addr(OTEL_HTTP_PORT).expect("otlp http port");
    let logs_url = format!("http://{addr}/v1/logs");
    wait_http_responds(&logs_url)
        .await
        .expect("otelcol HTTP listener ready");

    let cfg = http_config(logs_url).expect("loopback HTTP config");
    let manifest = find_mapping_manifest("ocsf", Some("1.9")).expect("ocsf manifest");
    let json_env = build_stream_envelope(
        "finding",
        "fnd-otlp-json-1",
        1,
        "org_default",
        false,
        manifest.schema_ref(),
        json!({"time": 1_700_000_000_000_i64, "severity_id": 4, "marker": "json-marker-1"}),
        "2026-12-02T00:00:00Z",
    );
    let pb_env = build_stream_envelope(
        "finding",
        "fnd-otlp-proto-2",
        2,
        "org_default",
        false,
        manifest.schema_ref(),
        json!({"time": 1_700_000_001_000_i64, "severity_id": 4, "marker": "proto-marker-2"}),
        "2026-12-02T00:00:01Z",
    );

    let pb_outcome = deliver_otlp_http(&cfg, OtlpWireFormat::Protobuf, &[pb_env])
        .await
        .expect("otlp protobuf delivery");
    assert!(
        matches!(
            pb_outcome,
            DeliveryOutcome::Delivered {
                http_status: 200,
                ..
            }
        ),
        "unexpected OTLP protobuf outcome: {pb_outcome:?}"
    );

    let service_name = format!(
        "service.name: Str({})",
        embedded_brand_identity().product_uid
    );
    wait_for_service_text(
        || service.logs(),
        &[
            &service_name,
            "grdr.export",
            "grdr.dedup_key: Str(finding:fnd-otlp-proto-2:2)",
            "grdr.stream: Str(finding)",
            "proto-marker-2",
        ],
    )
    .await
    .expect("collector decoded protobuf resource, scope, log attributes and body");

    let json_outcome = deliver_otlp_http(&cfg, OtlpWireFormat::Json, &[json_env])
        .await
        .expect("otlp json delivery");
    assert!(
        matches!(
            json_outcome,
            DeliveryOutcome::Delivered {
                http_status: 200,
                ..
            }
        ),
        "unexpected OTLP JSON outcome: {json_outcome:?}"
    );

    wait_for_service_text(
        || service.logs(),
        &[
            "grdr.dedup_key: Str(finding:fnd-otlp-json-1:1)",
            "json-marker-1",
        ],
    )
    .await
    .expect("collector decoded JSON log attributes and body");

    let malformed = deliver_http_post(&cfg, "application/x-protobuf", vec![0xff; 11])
        .await
        .expect("malformed protobuf gets 400");
    assert!(
        matches!(
            malformed,
            DeliveryOutcome::DeadLetter {
                http_status: 400,
                ..
            }
        ),
        "malformed protobuf must be rejected with 400: {malformed:?}"
    );
}

#[tokio::test]
async fn syslog_rfc5425_over_tls_delivers_to_syslog_ng_container() {
    let Some(service) = acquire_managed(
        &SYSLOG_NG,
        &[ContainerFile {
            container_path: "/etc/syslog-ng/syslog-ng.conf",
            contents: SYSLOG_NG_CONF.as_bytes(),
        }],
    )
    .expect("syslog-ng service") else {
        return;
    };

    let addr = service.addr(SYSLOG_TLS_PORT).expect("syslog tls port");
    let receipt = sample_receipt("rcpt-tls-1", "https://api.example.com/exfil");
    let cef = format_cef_line(
        &receipt,
        RedactionPolicy::StrictP8,
        embedded_brand_identity(),
    );
    let msg1 = format_syslog_message(
        &cef,
        134,
        "grdr-edge-1",
        "2026-12-02T00:00:00Z",
        "finding:fnd-tls-1:1",
    );
    let second_body = "grdr second rfc5425 frame";
    let msg2 = format_syslog_message(
        second_body,
        134,
        "grdr-edge-1",
        "2026-12-02T00:00:01Z",
        "finding:fnd-tls-2:1",
    );

    let untrusted = loopback_policy().expect("loopback egress policy");
    let tls_deadline = Instant::now() + OBSERVE_TIMEOUT;
    loop {
        let untrusted_err = deliver_syslog_rfc5425(
            "127.0.0.1",
            addr.port(),
            &untrusted,
            true,
            std::slice::from_ref(&msg1),
        )
        .await
        .expect_err("untrusted self-signed CA must fail TLS verification");
        if matches!(
            &untrusted_err,
            ExportError::Transient(detail) if detail.contains("invalid peer certificate")
        ) {
            break;
        }
        assert!(
            Instant::now() < tls_deadline,
            "syslog-ng TLS listener never rejected untrusted certificate: {untrusted_err:?}"
        );
        tokio::time::sleep(OBSERVE_POLL).await;
    }

    let ca_pem = service
        .read_file("/etc/syslog-ng/ca.crt")
        .expect("read syslog CA");
    let trusted = untrusted
        .with_custom_ca_pem(&ca_pem)
        .expect("custom CA policy");
    let messages = [msg1, msg2];
    deliver_syslog_rfc5425("127.0.0.1", addr.port(), &trusted, true, &messages)
        .await
        .expect("deliver RFC 5425 syslog over TLS");

    let written = wait_for_service_text(
        || {
            service
                .read_file(SYSLOG_OUTPUT_PATH)
                .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
        },
        &[cef.as_str(), second_body],
    )
    .await
    .expect("syslog-ng parsed both RFC 5425 frames and wrote them to file");
    let lines: Vec<_> = written.lines().collect();
    let [first, second] = lines.as_slice() else {
        panic!("expected exactly two syslog lines: {written}");
    };
    for (line, body) in [(first, cef.as_str()), (second, second_body)] {
        assert!(line.contains(" grdr-edge-1 "), "{line}");
        assert!(line.ends_with(body), "{line}");
    }
}

#[tokio::test]
async fn elastic_bulk_indexes_ecs_documents_in_opensearch_and_surfaces_item_errors() {
    let Some(service) = acquire_managed(&OPENSEARCH, &[]).expect("opensearch service") else {
        return;
    };
    let addr = service.addr(OPENSEARCH_PORT).expect("opensearch port");
    let base = format!("http://{addr}");
    wait_http_ok(&format!("{base}/_cluster/health"))
        .await
        .expect("opensearch cluster ready");

    let prefix = "sk";
    let rest = ["container", "redaction", "check"].join("-");
    let synthetic_marker = format!("{prefix}-{rest}");
    let mut first_receipt = sample_receipt("rcpt-os-1", "https://api.example.com/exfil");
    first_receipt.reason = format!("Blocked {} {synthetic_marker} before egress", "Bearer");
    let receipts = vec![
        first_receipt,
        sample_receipt("rcpt-os-2", "https://api.example.com/status"),
    ];
    let ndjson = format_elastic_bulk_ndjson("grdr-events", &receipts, RedactionPolicy::StrictP8)
        .expect("ecs bulk ndjson");

    let cfg = http_config(format!("{base}/_bulk?refresh=wait_for")).expect("loopback HTTP config");
    let outcome = deliver_elastic_bulk(&cfg, &ndjson)
        .await
        .expect("deliver bulk to opensearch");
    assert!(
        matches!(
            outcome,
            DeliveryOutcome::Delivered {
                http_status: 200,
                ..
            }
        ),
        "unexpected OpenSearch _bulk outcome: {outcome:?}"
    );

    let client = local_http_client().expect("local HTTP client");
    let doc1: Value = client
        .get(format!("{base}/grdr-events/_doc/rcpt-os-1"))
        .send()
        .await
        .expect("fetch doc1")
        .error_for_status()
        .expect("doc1 200")
        .json()
        .await
        .expect("doc1 json");
    assert_eq!(doc1["found"], true);
    assert_eq!(doc1["_source"]["ecs"]["version"], "9.5.0");
    assert_eq!(doc1["_source"]["rule"]["id"], "essentials.egress-secrets");
    assert_eq!(doc1["_source"]["message"], "[redacted secret material]");
    let doc1_text = doc1.to_string();
    assert!(
        !doc1_text.contains(&synthetic_marker),
        "P8 redaction must strip secrets before indexing: {doc1_text}"
    );

    let doc2: Value = client
        .get(format!("{base}/grdr-events/_doc/rcpt-os-2"))
        .send()
        .await
        .expect("fetch doc2")
        .error_for_status()
        .expect("doc2 200")
        .json()
        .await
        .expect("doc2 json");
    assert_eq!(doc2["found"], true);

    client
        .put(format!("{base}/grdr-strict"))
        .json(&json!({
            "mappings": {
                "properties": {
                    "severity_num": { "type": "integer" }
                }
            }
        }))
        .send()
        .await
        .expect("create strict index")
        .error_for_status()
        .expect("strict index 200");

    let mixed_ndjson = "\
{\"index\":{\"_index\":\"grdr-strict\",\"_id\":\"ok-1\"}}
{\"severity_num\":4}
{\"index\":{\"_index\":\"grdr-strict\",\"_id\":\"bad-1\"}}
{\"severity_num\":\"not-an-integer\"}
";
    let partial = deliver_elastic_bulk(&cfg, mixed_ndjson)
        .await
        .expect("partial bulk rejection");
    assert!(
        matches!(
            partial,
            DeliveryOutcome::PartialSuccessRejected {
                rejected_count: 1,
                ref reason,
            } if reason.contains("bad-1")
        ),
        "expected OpenSearch mapper error to surface as PartialSuccessRejected: {partial:?}"
    );
}
