//! The format versions the stability page states (site/content/docs/
//! stability.md): the tests hold the code to them.

/// The version in the page's format table row whose first cell is `format`.
pub fn version(format: &str) -> u64 {
    let page = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../site/content/docs/stability.md"
    );
    let text = std::fs::read_to_string(page).unwrap();
    text.lines()
        .filter_map(|line| line.strip_prefix("| "))
        .filter_map(|row| row.split_once(" | "))
        .find(|(cell, _)| *cell == format)
        .and_then(|(_, rest)| rest.split(" | ").next()?.parse().ok())
        .unwrap_or_else(|| panic!("no version for {format:?} in {page}"))
}
