//! A minimal MCP server with one tool, `run`, that runs a command in a
//! cage on the server's working directory: JSON-RPC 2.0 over standard input
//! and output, one message per line.
//!
//! ```text
//! cargo run --example mcp_server
//! {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"command":["ls"]}}}
//! ```
//!
//! The cage is made once and reused for every call. A call's result holds
//! what the command wrote, its exit status and what the sandbox denied it
//! (by kind), so the client can tell a failing command from a refused one.

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use procage::policy::{AbsPath, presets};
use procage::{Cage, CageOptions};
use serde_json::{Value, json};

fn main() {
    if let Err(e) = serve() {
        eprintln!("mcp_server: {e:#}");
        std::process::exit(1);
    }
}

fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = AbsPath::try_from(std::env::current_dir()?)?;
    let cage = Cage::with_options(
        &presets::agent_workspace::v3(&workspace),
        &CageOptions::default().with_violations(),
    )?;
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle(&cage, &request),
            Err(e) => Some(error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(reply) = reply {
            writeln!(out, "{reply}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// The reply to `request`; `None` for a notification.
fn handle(cage: &Cage, request: &Value) -> Option<Value> {
    let id = request.get("id")?.clone();
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let result = match request["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "procage-example", "version": env!("CARGO_PKG_VERSION") },
        }),
        "tools/list" => json!({ "tools": [{
            "name": "run",
            "description": "Runs a command in a sandbox on the workspace: it may read and \
                            write the workspace only, and reach no network.",
            "inputSchema": {
                "type": "object",
                "properties": { "command": { "type": "array", "items": { "type": "string" } } },
                "required": ["command"],
            },
        }]}),
        "tools/call" if params["name"] == "run" => run(cage, &params["arguments"]["command"]),
        "tools/call" => return Some(error(id, -32602, "unknown tool")),
        _ => return Some(error(id, -32601, "method not found")),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

/// The `run` tool: the command's output, status and violations as text.
fn run(cage: &Cage, command: &Value) -> Value {
    let argv: Vec<&str> = command
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let Some((program, args)) = argv.split_first() else {
        return tool_error("`command` must be a non-empty list of strings");
    };
    let mut cmd = Command::new(program);
    // stdin is the protocol stream: the tool must not read it.
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = match cage.spawn(&mut cmd) {
        Ok(child) => child.output_timeout(Duration::from_secs(60)),
        // The error's remedy is for the operator, not for the model.
        Err(e) => return tool_error(&e.to_string()),
    };
    let out = match out {
        Ok(out) => out,
        Err(e) => return tool_error(&e.to_string()),
    };
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.timed_out {
        text.push_str("\n[ended after 60 s]");
    }
    for v in &out.violations {
        text.push_str(&format!(
            "\n[sandbox denied {}: {}]",
            v.kind,
            v.target.as_deref().unwrap_or(&v.operation)
        ));
    }
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": !out.success(),
    })
}

fn tool_error(message: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": message }], "isError": true })
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
