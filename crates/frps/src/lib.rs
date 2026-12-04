//! `libfrps`: C ABI for the rtunnel relay.
//!
//! `frps_new` parses the JSON config, `frps_start` binds the listeners inside
//! a dedicated Tokio runtime, and `frps_stop` tears it down.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;
use std::time::Duration;

use rtunnel::config::RelayConfig;
use rtunnel::relay::{self, RelayHandle};
use rtunnel_capi_common::{clear_last_error, cstr_arg, guard, last_error_ptr, set_last_error};

pub struct FrpsHandle {
    cfg: RelayConfig,
    running: Mutex<Option<Running>>,
}

struct Running {
    runtime: tokio::runtime::Runtime,
    relay: RelayHandle,
}

#[no_mangle]
pub extern "C" fn frps_abi_version() -> u32 {
    2
}

#[no_mangle]
pub extern "C" fn frps_last_error() -> *const c_char {
    last_error_ptr()
}

/// # Safety
/// `s` must be a pointer returned by this library, or null.
#[no_mangle]
pub unsafe extern "C" fn frps_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

/// # Safety
/// `config_json` must be null or a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn frps_new(config_json: *const c_char) -> *mut FrpsHandle {
    clear_last_error();
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<*mut FrpsHandle, String> {
        let json = unsafe { cstr_arg(config_json, "config_json") }?;
        let cfg: RelayConfig =
            serde_json::from_str(json).map_err(|e| format!("parse config: {e}"))?;
        if cfg.route.is_empty() {
            return Err("config has no routes".to_string());
        }
        Ok(Box::into_raw(Box::new(FrpsHandle {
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
            set_last_error("panic in frps_new");
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `handle` must be a pointer returned by `frps_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frps_start(handle: *mut FrpsHandle) -> c_int {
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
            .thread_name("rtunnel-frps")
            .build()
            .map_err(|e| format!("build runtime: {e}"))?;
        let relay = runtime
            .block_on(relay::spawn(handle.cfg.clone()))
            .map_err(|e| format!("start relay: {e:#}"))?;
        *slot = Some(Running { runtime, relay });
        Ok(())
    })
}

/// # Safety
/// `handle` must be a pointer returned by `frps_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frps_stop(handle: *mut FrpsHandle, timeout_ms: c_int) -> c_int {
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
            running.relay.abort();
            running
                .runtime
                .shutdown_timeout(Duration::from_millis(timeout_ms.max(0) as u64));
        }
        Ok(())
    })
}

/// # Safety
/// `handle` must be a pointer returned by `frps_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frps_free(handle: *mut FrpsHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = frps_stop(handle, 1_000);
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// # Safety
/// `handle` must be a pointer returned by `frps_new`, or null.
#[no_mangle]
pub unsafe extern "C" fn frps_status_json(handle: *const FrpsHandle) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("null handle");
        return ptr::null_mut();
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<*mut c_char, String> {
        let handle = unsafe { &*handle };
        let guard = handle
            .running
            .lock()
            .map_err(|_| "handle mutex poisoned".to_string())?;

        let doc = match guard.as_ref() {
            Some(running) => {
                let snapshot = running.relay.status();
                let routes: BTreeMap<String, String> = running
                    .relay
                    .routes
                    .iter()
                    .map(|(name, addr)| (name.clone(), addr.to_string()))
                    .collect();
                serde_json::json!({
                    "role": "frps",
                    "running": true,
                    "control": snapshot.control_listen,
                    "status": snapshot.status_listen,
                    "routes": routes,
                    "uptime_secs": snapshot.uptime_secs,
                    "route_stats": snapshot.routes,
                })
            }
            None => serde_json::json!({
                "role": "frps",
                "running": false,
                "control": null,
                "status": null,
                "routes": null,
                "uptime_secs": 0,
                "route_stats": null,
            }),
        };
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
            set_last_error("panic in frps_status_json");
            ptr::null_mut()
        }
    }
}
