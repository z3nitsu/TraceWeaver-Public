//! Opens and closes only the deliberately built sibling fixture library twice in sequence.
use std::path::Path;
use tw_test_dynamic_loading::{
    set_call_mode, traceweaver_consume, traceweaver_transform, EXPECTED,
};

/// Resolves exactly the known harmless sibling-plugin marker while its loader handle is live.
/// This is fixture evidence only; the returned address is never invoked.
///
/// # Safety
/// `handle` must be a live handle returned by this fixture's platform loader.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn traceweaver_resolve_fixture_target(
    handle: *mut std::ffi::c_void,
) -> *mut std::ffi::c_void {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetProcAddress(
                handle: *mut std::ffi::c_void,
                name: *const u8,
            ) -> *mut std::ffi::c_void;
        }
        GetProcAddress(handle, c"traceweaver_plugin_marker".as_ptr().cast())
    }
    #[cfg(target_os = "linux")]
    {
        #[link(name = "dl")]
        extern "C" {
            fn dlsym(
                handle: *mut std::ffi::c_void,
                name: *const std::ffi::c_char,
            ) -> *mut std::ffi::c_void;
        }
        dlsym(handle, c"traceweaver_plugin_marker".as_ptr())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = handle;
        std::ptr::null_mut()
    }
}

#[cfg(target_os = "windows")]
fn load_and_unload(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(path: *const u16) -> *mut std::ffi::c_void;
        fn FreeLibrary(handle: *mut std::ffi::c_void) -> i32;
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // The canonical path names our trusted sibling fixture. It is NUL-terminated
    // and remains alive across the call; the returned handle is freed exactly once.
    let handle = unsafe { LoadLibraryW(name.as_ptr()) };
    if handle.is_null() {
        return Err(format!("LoadLibraryW: {}", std::io::Error::last_os_error()));
    }
    if unsafe { traceweaver_resolve_fixture_target(handle) }.is_null() {
        let _ = unsafe { FreeLibrary(handle) };
        return Err("GetProcAddress did not resolve fixture marker".into());
    }
    if unsafe { FreeLibrary(handle) } == 0 {
        return Err(format!("FreeLibrary: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn load_and_unload(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    #[link(name = "dl")]
    extern "C" {
        fn dlopen(path: *const std::ffi::c_char, flags: i32) -> *mut std::ffi::c_void;
        fn dlerror() -> *const std::ffi::c_char;
        fn dlclose(handle: *mut std::ffi::c_void) -> i32;
    }
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // Clear an earlier loader error so a failed dlopen can be reported accurately.
    unsafe { dlerror() };
    // RTLD_NOW resolves dependencies before success. No symbols or pointers escape
    // this scope, and dlclose releases the handle reference; actual unmapping is
    // loader- and reference-count-dependent and is not asserted here.
    let handle = unsafe { dlopen(name.as_ptr(), 2) };
    if handle.is_null() {
        let error = unsafe { dlerror() };
        let detail = if error.is_null() {
            "loader supplied no error text".into()
        } else {
            unsafe { std::ffi::CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(format!("dlopen failed for sibling fixture: {detail}"));
    }
    if unsafe { traceweaver_resolve_fixture_target(handle) }.is_null() {
        let _ = unsafe { dlclose(handle) };
        return Err("dlsym did not resolve fixture marker".into());
    }
    if unsafe { dlclose(handle) } != 0 {
        return Err("dlclose failed for sibling fixture".into());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn load_and_unload(_path: &Path) -> Result<(), String> {
    Err("dynamic-loading fixture supports Windows and Linux only".into())
}

fn main() -> Result<(), String> {
    let mode = match std::env::var("TRACEWEAVER_FIXTURE_CALL_MODE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("normal") => 0,
        Ok("concurrent") => 1,
        Ok("nonreturn") => 2,
        Ok("abrupt") => 3,
        _ => return Err("invalid TRACEWEAVER_FIXTURE_CALL_MODE".into()),
    };
    set_call_mode(mode);
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let library = if cfg!(target_os = "windows") {
        "tw_test_dynamic_plugin.dll"
    } else {
        "libtw_test_dynamic_plugin.so"
    };
    let path = executable
        .parent()
        .ok_or("missing executable directory")?
        .join(library)
        .canonicalize()
        .map_err(|e| format!("build the sibling plugin first: {e}"))?;
    load_and_unload(&path)?;
    let mut output = [0_u8; 64];
    // The stack array satisfies the exported function's writable-buffer contract.
    let length = unsafe { traceweaver_transform(output.as_mut_ptr(), output.len()) };
    assert_eq!(&output[..length], EXPECTED);
    // The consumer reads the same live buffer after the transformation returns.
    let expected_checksum = EXPECTED.iter().map(|byte| u32::from(*byte)).sum::<u32>();
    if mode == 1 {
        std::thread::scope(|scope| {
            let first = scope.spawn(|| unsafe { traceweaver_consume(output.as_ptr(), length) });
            let second = scope.spawn(|| unsafe { traceweaver_consume(output.as_ptr(), length) });
            assert_eq!(first.join().unwrap(), expected_checksum);
            assert_eq!(second.join().unwrap(), expected_checksum);
        });
    } else {
        let checksum = unsafe { traceweaver_consume(output.as_ptr(), length) };
        assert_eq!(checksum, expected_checksum);
    }
    assert_eq!(&output[..length], EXPECTED);
    load_and_unload(&path)?;
    println!("TraceWeaver dynamic fixture: two load/close calls completed");
    Ok(())
}
