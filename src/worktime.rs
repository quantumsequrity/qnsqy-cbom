//! How long the work of a test takes, for the tests that show that no input
//! makes the tool slow.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The processor time that this thread has used. A clock on the wall counts
/// what other programs do on a busy computer as well. Where the system does
/// not tell it, the time on that clock since the first call.
pub fn used() -> Duration {
    static FIRST: OnceLock<Instant> = OnceLock::new();
    let first = FIRST.get_or_init(Instant::now);
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse().ok())
        .map_or_else(|| first.elapsed(), Duration::from_nanos)
}

#[test]
fn work_is_counted_and_waiting_is_not() {
    let start = used();
    let mut sum = 0u64;
    while used() - start < Duration::from_millis(20) {
        sum = std::hint::black_box(sum.wrapping_add(1));
    }
    assert!(sum > 0);
    if std::fs::metadata("/proc/thread-self/schedstat").is_ok() {
        let start = used();
        std::thread::sleep(Duration::from_millis(300));
        assert!(used() - start < Duration::from_millis(200));
    }
}
