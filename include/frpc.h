/*
 * libfrpc — C ABI for the rtunnel client.
 *
 * The config is a JSON object with the same fields as examples/client.json.
 * Control messages and all proxied streams share one mTLS connection.
 * Build with: cargo build --release
 * Link with:  -L target/release -lfrpc
 *
 * Threading: a handle may be used from multiple threads; start/stop/status are
 * serialized internally. Do not call frpc_free while another thread is using
 * the handle.
 */
#ifndef RTUNNEL_FRPC_H
#define RTUNNEL_FRPC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FrpcHandle FrpcHandle;

/* ABI version, currently 2. Check this after loading the library. */
uint32_t frpc_abi_version(void);

/*
 * Parse `config_json` and allocate a handle. Does not start any threads.
 * Returns NULL on error; call frpc_last_error() for a message.
 * The string only needs to live for the duration of this call.
 */
FrpcHandle *frpc_new(const char *config_json);

/* Start the client in a background runtime. Non-blocking. 0 on success. */
int frpc_start(FrpcHandle *handle);

/* Stop the client and shut the runtime down. timeout_ms <= 0 means no wait. */
int frpc_stop(FrpcHandle *handle, int timeout_ms);

/* Stop if needed, then free the handle. NULL is a no-op. */
void frpc_free(FrpcHandle *handle);

/*
 * JSON snapshot: {"role":"frpc","running":bool,"relay":...,
 * "services":[{"name":...,"local":...}]}.
 * Returns a string owned by the caller; release it with frpc_string_free().
 * Returns NULL on error.
 */
char *frpc_status_json(const FrpcHandle *handle);

/*
 * Last error on the calling thread. Valid until the next library call on the
 * same thread. Never NULL for a real error.
 */
const char *frpc_last_error(void);

/* Release a string returned by frpc_status_json(). NULL is a no-op. */
void frpc_string_free(char *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* RTUNNEL_FRPC_H */
