//! Async: spawn on a tokio runtime, watch the run's violations as they
//! happen, and collect its output (feature `tokio`).
//!
//! ```text
//! cargo run --example tokio_stream --features tokio
//! ```

use procage::policy::{AbsPath, presets};
use procage::{Cage, CageOptions};

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    if let Err(e) = runtime.block_on(run()) {
        eprintln!("tokio_stream: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = AbsPath::try_from(std::fs::canonicalize(std::env::temp_dir())?)?;
    let cage = Cage::with_options(
        &presets::agent_readonly::v3(&workspace),
        &CageOptions::default().with_violations(),
    )?;
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .args([
            "-c",
            "echo caged; touch denied-by-the-cage 2>/dev/null; exit 0",
        ])
        .stdout(std::process::Stdio::piped());
    let mut child = cage.spawn_async(&mut command)?;
    // Live, as the kernel reports them; the stream ends with the record.
    let watcher = child.violation_stream().map(|mut stream| {
        tokio::spawn(async move {
            while let Some(v) = stream.next().await {
                println!("live: {} {}", v.kind, v);
            }
        })
    });
    let out = child.output().await?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    println!("exit: {}, {} violations", out.status, out.violations.len());
    if let Some(watcher) = watcher {
        watcher.await?;
    }
    Ok(())
}
