//! The README's quick start: list the current directory in a read-only
//! cage. CI checks that the README shows the lines between the markers
//! verbatim, and runs this example.
//!
//! ```text
//! cargo run --example quickstart
//! ```

fn main() {
    if let Err(e) = run() {
        // `{:#}`: the message, one line per item, and what to do about it.
        eprintln!("quickstart: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // quick start: begin
    use procage::Cage;
    use procage::policy::{AbsPath, presets};

    let workspace = AbsPath::try_from(std::env::current_dir()?)?;
    let cage = Cage::new(&presets::agent_readonly::v4(&workspace))?;
    let out = cage.output(&mut std::process::Command::new("ls"))?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    // quick start: end
    Ok(())
}
