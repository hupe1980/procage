//! The macOS link check's reader of `getattrlistbulk` records: whatever the
//! buffer holds and however many records it claims, the reader returns
//! records or an error, never panics, and every name it returns lies inside
//! the buffer and holds no NUL.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u8, &[u8])| {
    let (count, buf) = input;
    let Ok(records) = procage::audit::bulk::parse(buf, usize::from(count)) else {
        return;
    };
    assert_eq!(records.len(), usize::from(count));
    let range = buf.as_ptr_range();
    for r in records {
        assert!(!r.name.contains(&0));
        if !r.name.is_empty() {
            assert!(range.contains(&r.name.as_ptr()));
            assert!(r.name.as_ptr_range().end <= range.end);
        }
    }
});
