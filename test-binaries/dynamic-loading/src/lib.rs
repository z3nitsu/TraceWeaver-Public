pub const EXPECTED: &[u8] = b"TRACEWEAVER_M1_OK";
static CALL_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static CALL_BARRIER: std::sync::OnceLock<std::sync::Barrier> = std::sync::OnceLock::new();

pub fn set_call_mode(mode: u8) {
    CALL_MODE.store(mode, std::sync::atomic::Ordering::Relaxed);
}

/// Harmless selected-API fixture: consume at most 1024 bytes without modifying them.
///
/// # Safety
/// `input` must point to at least `length.min(1024)` readable bytes when nonzero.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn traceweaver_consume(input: *const u8, length: usize) -> u32 {
    let mut checksum = 0;
    for index in 0..length.min(1024) {
        checksum += u32::from(input.add(index).read());
    }
    match CALL_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        // Both exported invocations have entered before either may return.
        1 => {
            CALL_BARRIER
                .get_or_init(|| std::sync::Barrier::new(2))
                .wait();
        }
        // Deliberate clean process termination before the function can return.
        2 => {
            std::process::exit(0);
        }
        // Deliberate abrupt process termination. Pending asynchronous evidence
        // may not reach the host; the verifier must report that limitation.
        3 => std::process::abort(),
        _ => {}
    }
    checksum
}

/// A bounded function boundary supported by the bundled Frida agent.
///
/// # Safety
/// `output` must point to at least `capacity` writable bytes.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn traceweaver_transform(output: *mut u8, capacity: usize) -> usize {
    let length = capacity.min(EXPECTED.len());
    std::ptr::copy_nonoverlapping(EXPECTED.as_ptr(), output, length);
    length
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumer_is_bounded_and_does_not_modify_input() {
        let input = [7_u8; 1025];
        assert_eq!(
            unsafe { traceweaver_consume(input.as_ptr(), input.len()) },
            7 * 1024
        );
        assert_eq!(input, [7; 1025]);
        assert_eq!(unsafe { traceweaver_consume(std::ptr::null(), 0) }, 0);
    }

    #[test]
    fn bounded_marker_preserves_bytes_outside_capacity() {
        let mut output = [0xaa; 64];
        let length = unsafe { traceweaver_transform(output.as_mut_ptr(), 5) };
        assert_eq!(length, 5);
        assert_eq!(&output[..5], b"TRACE");
        assert!(output[5..].iter().all(|byte| *byte == 0xaa));
    }
}
