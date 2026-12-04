/*
 * libfrps — C ABI for the rtunnel relay.
 *
 * The config is a JSON object with the same fields as examples/relay.json,
 * including the optional `status_listen` address. Control messages and all
 * proxied streams share one mTLS connection.
 * Build with: cargo build --release
 * Link with:  -L target/release -lfrps
 *
 * Threading: a handle may be used from multiple threads; start/stop/status are
 * serialized internally. Do not call frps_free while another thread is using
 * the handle.
 */
#ifndef RTUNNEL_FRPS_H
#define RTUNNEL_FRPS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FrpsHandle FrpsHandle;

/* ABI version, currently 2. Check this after loading the library. */
uint32_t frps_abi_version(void);

/*
 * Parse `config_json` and allocate a handle. Listeners are not bound until
 * frps_start(). Returns NULL on error; call frps_last_error().
 */
FrpsHandle *frps_new(const char *config_json);

/*
 * Bind the listeners and start serving in a background runtime.
 * Returns 0 on success, -1 on error (see frps_last_error()).
 */
int frps_start(FrpsHandle *handle);

/* Stop the relay and shut the runtime down. timeout_ms <= 0 means no wait. */
int frps_stop(FrpsHandle *handle, int timeout_ms);

/* Stop if needed, then free the handle. NULL is a no-op. */
void frps_free(FrpsHandle *handle);

/*
 * JSON snapshot:
 *   {"role":"frps","running":bool,
 *    "control":"ip:port","status":"ip:port"|null,
 *    "routes":{"name":"ip:port"},
 *    "uptime_secs":u64,
 *    "route_stats":{"name":{"listen":"ip:port","client_online":bool,
 *      "active_connections":u64,"total_connections":u64,
 *      "bytes_from_users":u64,"bytes_to_users":u64}}}
 * `control`/`status`/`routes`/`route_stats` are null until started.
 * Returns a string owned by the caller; release it with frps_string_free().
 */
char *frps_status_json(const FrpsHandle *handle);

/*
 * Last error on the calling thread. Valid until the next library call on the
 * same thread. Never NULL for a real error.
 */
const char *frps_last_error(void);

/* Release a string returned by frps_status_json(). NULL is a no-op. */
void frps_string_free(char *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* RTUNNEL_FRPS_H */
