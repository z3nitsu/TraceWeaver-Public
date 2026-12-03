//! Harmless library used solely to observe explicit loader lifecycle events.

/// A stable export keeps this intentionally inert test library identifiable.
#[no_mangle]
pub extern "C" fn traceweaver_plugin_marker() -> u32 {
    42
}

#[cfg(test)]
mod tests {
    #[test]
    fn marker_is_stable() {
        assert_eq!(super::traceweaver_plugin_marker(), 42);
    }
}
