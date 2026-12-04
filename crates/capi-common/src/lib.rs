//! Shared helpers for the rtunnel C ABI facades.
//!
//! The C ABI is a boundary, not a framework: keep it small, allocation-light,
//! and panic-free across the edge.

use std::cell::RefCell;
use std::ffi::{c_char, CStr, CString};

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

pub fn clear_last_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

pub fn set_last_error(msg: impl AsRef<str>) {
    let text = msg.as_ref().replace('\0', " ");
    let c = CString::new(text).unwrap_or_else(|_| CString::new("unknown error").expect("static"));
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(c));
}

/// Pointer to the last error on this thread. Valid until the next call that
/// sets an error on the same thread.
pub fn last_error_ptr() -> *const c_char {
    LAST_ERROR.with(|slot| {
        slot.borrow()
            .as_ref()
            .map_or(std::ptr::null(), |c| c.as_ptr())
    })
}

/// # Safety
/// `ptr` must be null or a valid NUL-terminated C string.
pub unsafe fn cstr_arg<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{name} is null"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| format!("{name} is not valid UTF-8"))
}

/// Run a fallible entry point, converting panics into `-1` plus a last error.
pub fn guard<F>(f: F) -> i32
where
    F: FnOnce() -> Result<(), String>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("panic crossed the C ABI boundary");
            -1
        }
    }
}
