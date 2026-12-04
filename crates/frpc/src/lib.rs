//! `libfrpc`: C ABI for the rtunnel client.
//!
//! The handle owns a Tokio runtime. `frpc_start` is non-blocking; `frpc_stop`
//! shuts the runtime down with a timeout. All entry points catch panics.

use std::ffi::{c_char, c_int, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;
use std::time::Duration;

use rtunnel::client::{self, ClientHandle};
use rtunnel::config::ClientConfig;
use rtunnel_capi_common::{clear_last_error, cstr_arg, guard, last_error_ptr, set_last_error};

pub struct FrpcHandle {
    cfg: ClientConfig,
    running: Mutex<Option<Running>>,
}

struct Running {
    runtime: tokio::runtime::Runtime,
    client: ClientHandle,
}

#[no_mangle]
pub extern "C" fn frpc_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn frpc_last_error() -> *const c_char {
    last_error_ptr()
}

/// # Safety
/// `s` must be a pointer returned by this library, or null.
#[no_mangle]
pub unsafe extern "C" fn frpc_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

/// # Safety
/// `config_json` must be null or a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn frpc_new(config_json: *const c_char) -> *mut FrpcHandle {
    clear_last_error();
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<*mut FrpcHandle, String> {
        let json = unsafe { cstr_arg(config_json, "config_json") }?;
        let cfg: ClientConfig =
            serde_json::from_str(json).map_err(|e| format!("parse config: {e}"))?;
        if cfg.service.is_empty() {
            return Err("config has no services".to_string());
        }
        Ok(Box::into_raw(Box::new(FrpcHandle {
            cfg,
            running: Mutex::new(None),
        })))
    }));
    match result {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_last_error(e);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in frpc_new");
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `handle` must be a pointer returned by `frpc_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frpc_start(handle: *mut FrpcHandle) -> c_int {
    clear_last_error();
    if handle.is_null() {
        set_last_error("null handle");
        return -1;
    }
    let handle = unsafe { &*handle };
    guard(|| {
        let mut slot = handle
            .running
            .lock()
            .map_err(|_| "handle mutex poisoned".to_string())?;
        if slot.is_some() {
            return Ok(());
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("rtunnel-frpc")
            .build()
            .map_err(|e| format!("build runtime: {e}"))?;
        let client = {
            let _enter = runtime.enter();
            client::spawn(handle.cfg.clone()).map_err(|e| format!("start client: {e:#}"))?
        };
        *slot = Some(Running { runtime, client });
        Ok(())
    })
}

/// # Safety
/// `handle` must be a pointer returned by `frpc_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frpc_stop(handle: *mut FrpcHandle, timeout_ms: c_int) -> c_int {
    clear_last_error();
    if handle.is_null() {
        set_last_error("null handle");
        return -1;
    }
    let handle = unsafe { &*handle };
    guard(|| {
        let mut slot = handle
            .running
            .lock()
            .map_err(|_| "handle mutex poisoned".to_string())?;
        if let Some(running) = slot.take() {
            running.client.abort();
            running
                .runtime
                .shutdown_timeout(Duration::from_millis(timeout_ms.max(0) as u64));
        }
        Ok(())
    })
}

/// # Safety
/// `handle` must be a pointer returned by `frpc_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frpc_free(handle: *mut FrpcHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = frpc_stop(handle, 1_000);
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// # Safety
/// `handle` must be a pointer returned by `frpc_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frpc_status_json(handle: *const FrpcHandle) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("null handle");
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<*mut c_char, String> {
        let handle = unsafe { &*handle };
        let running = handle
            .running
            .lock()
            .map(|slot| slot.is_some())
            .unwrap_or(false);
        let services: Vec<_> = handle
            .cfg
            .service
            .iter()
            .map(|s| serde_json::json!({ "name": s.name, "local": s.local }))
            .collect();
        let doc = serde_json::json!({
            "role": "frpc",
            "running": running,
            "relay": handle.cfg.relay,
            "data_relay": handle.cfg.data_relay,
            "services": services,
        });
        CString::new(doc.to_string())
            .map(CString::into_raw)
            .map_err(|_| "status contained a NUL byte".to_string())
    }));
    match result {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            set_last_error(e);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in frpc_status_json");
            ptr::null_mut()
        }
    }
}
