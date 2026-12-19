//! `unsafe` code exists only in `src/macos/sys.rs`, `src/linux/sys.rs` and the command's
//! `src/bin/procage/sys.rs`, and every use there has a `// SAFETY:` comment in the comment block
//! directly above it.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Lines that use `unsafe` as a keyword (not in comments, lint names or
/// prose such as the command's help): the word followed by what only the
/// keyword is followed by (a block, `fn`, `impl`, `extern`, `trait`, or an
/// attribute's parenthesis).
fn unsafe_lines(text: &str) -> Vec<usize> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let keyword = |code: &str, at: usize| {
        let rest = code[at + "unsafe".len()..].trim_start();
        !code[..at].ends_with(word)
            && (rest.is_empty()
                || rest.starts_with(['{', '('])
                || ["fn", "impl", "extern", "trait"]
                    .iter()
                    .any(|k| rest.strip_prefix(k).is_some_and(|r| !r.starts_with(word))))
    };
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let code = line.split("//").next().unwrap_or("");
            code.match_indices("unsafe")
                .any(|(at, _)| keyword(code, at))
        })
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn unsafe_is_confined_to_the_sys_modules_with_safety_comments() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sys = [
        root.join("src/macos/sys.rs"),
        root.join("src/linux/sys.rs"),
        root.join("src/bin/procage/sys.rs"),
    ];
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut problems = Vec::new();
    let mut in_sys = 0;
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for i in unsafe_lines(&text) {
            let shown = format!("{}:{}", file.strip_prefix(root).unwrap().display(), i + 1);
            if !sys.contains(file) {
                problems.push(format!("{shown}: unsafe outside the sys modules"));
                continue;
            }
            in_sys += 1;
            let block = lines[..i]
                .iter()
                .rev()
                .take_while(|l| l.trim_start().starts_with("//"));
            let commented =
                lines[i].contains("// SAFETY:") || block.into_iter().any(|l| l.contains("SAFETY:"));
            // Foreign function pointer types are declarations, not unsafe
            // operations.
            let declaration = lines[i].contains("unsafe extern \"C\" fn");
            if !commented && !declaration {
                problems.push(format!("{shown}: unsafe without a SAFETY comment"));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        in_sys > 20,
        "found only {in_sys} unsafe uses in the sys modules"
    );
}

#[test]
fn the_scanner_finds_what_it_must() {
    assert_eq!(unsafe_lines("let x = unsafe { f() };"), [0]);
    assert_eq!(
        unsafe_lines("unsafe fn f() {}\nunsafe impl Send for S {}"),
        [0, 1]
    );
    assert_eq!(
        unsafe_lines("unsafe extern \"C\" {}\n#[unsafe(no_mangle)]"),
        [0, 1]
    );
    assert!(unsafe_lines("#![allow(unsafe_code)]\n// unsafe in a comment").is_empty());
    assert!(unsafe_lines("    invalid policy, an unsafe report path)").is_empty());
}
