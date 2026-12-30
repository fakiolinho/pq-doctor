use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn send(stdin: &mut impl Write, value: Value) {
    writeln!(stdin, "{}", serde_json::to_string(&value).unwrap()).unwrap();
    stdin.flush().unwrap();
}

fn recv(lines: &mut impl BufRead) -> Value {
    let mut line = String::new();
    lines.read_line(&mut line).unwrap();
    assert!(!line.is_empty(), "server closed stdout unexpectedly");
    serde_json::from_str(&line).unwrap()
}

#[test]
fn mcp_handshake_lists_tools_and_runs_info() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pq-doctor"))
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }
        }),
    );
    let init = recv(&mut stdout);
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "pq-doctor");

    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let list = recv(&mut stdout);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"pq_doctor_verify"));
    assert!(names.contains(&"pq_doctor_scan"));
    assert!(names.contains(&"pq_doctor_index"));

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "pq_doctor_info", "arguments": {} }
        }),
    );
    let info = recv(&mut stdout);
    assert_eq!(info["result"]["isError"], false);
    let text = info["result"]["content"][0]["text"].as_str().unwrap();
    let info: Value = serde_json::from_str(text).unwrap();
    assert_eq!(info["name"], "pq-doctor");
    assert_eq!(info["tools"].as_array().unwrap().len(), 9);

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "pq_doctor_verify",
                "arguments": { "pack": "/definitely/not/a/pack.zip" }
            }
        }),
    );
    let failed = recv(&mut stdout);
    assert_eq!(failed["result"]["isError"], true);
    let message = failed["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        message.contains("pq-doctor exited with status 1"),
        "{message}"
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
