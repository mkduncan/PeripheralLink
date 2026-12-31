#ifndef PL_C_API_H
#define PL_C_API_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pl/extension_abi.h"

#if defined(_WIN32)
  #if defined(PL_BUILD_SHARED)
    #define PL_C_API __declspec(dllexport)
  #elif defined(PL_USE_SHARED)
    #define PL_C_API __declspec(dllimport)
  #else
    #define PL_C_API
  #endif
#else
  #define PL_C_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PL_C_ABI_VERSION UINT32_C(1)

typedef struct PlContextOpaque*   pl_context_t;
typedef struct PlDeviceOpaque*    pl_device_t;
typedef struct PlSessionOpaque*   pl_session_t;
typedef struct PlSimulatorOpaque* pl_simulator_t;

PL_C_API uint32_t pl_abi_version(void);
PL_C_API const char* pl_sdk_version(void);
PL_C_API const char* pl_status_name(int32_t status);

/* Context & provider management */
PL_C_API int32_t pl_context_create(pl_context_t* out_ctx);
PL_C_API void    pl_context_destroy(pl_context_t ctx);
PL_C_API int32_t pl_register_provider(pl_context_t ctx, const PlProviderDescriptorV1* desc);
PL_C_API int32_t pl_load_plugin(pl_context_t ctx, const char* shared_lib_path);
PL_C_API int32_t pl_list_providers_json(pl_context_t ctx, char* out_json, size_t* inout_len);

/* Profiles & discovery */
PL_C_API int32_t pl_load_profile_file(pl_context_t ctx, const char* path, char* out_profile_id, size_t id_cap);
PL_C_API int32_t pl_load_profile_json(pl_context_t ctx, const char* json_text, char* out_profile_id, size_t id_cap);
PL_C_API int32_t pl_discover_json(pl_context_t ctx, const char* filter_json, char* out_json, size_t* inout_len);

/* Device connection & I/O */
PL_C_API int32_t pl_connect_uri(pl_context_t ctx, const char* uri, uint32_t deadline_ms, pl_device_t* out_dev);
PL_C_API int32_t pl_connect_with_policy(pl_context_t ctx, const char* uri, const char* profile_id,
                                        uint32_t deadline_ms, pl_device_t* out_dev,
                                        char* out_report_json, size_t* inout_report_len);
PL_C_API void    pl_device_close(pl_device_t dev);
PL_C_API int32_t pl_device_info_json(pl_device_t dev, char* out_json, size_t* inout_len);
PL_C_API int32_t pl_device_capabilities_json(pl_device_t dev, char* out_json, size_t* inout_len);
PL_C_API int32_t pl_stream_write(pl_device_t dev, const uint8_t* data, size_t len, size_t* out_written, uint32_t deadline_ms);
PL_C_API int32_t pl_stream_read(pl_device_t dev, uint8_t* buf, size_t cap, size_t* out_read, uint32_t deadline_ms);
PL_C_API int32_t pl_sink_write(pl_device_t dev, const uint8_t* data, size_t len, size_t* out_written, uint32_t deadline_ms);

/*
 * Since 0.15.0. One thread can write while another one waits in a read. Two reads, or two writes, go one after another.
 * A device that cannot do what is asked for returns PL_ERR_UNSUPPORTED, and pl_last_error_json names its transport.
 */

/* Waits until all that was written has left this computer, as far as the system knows. */
PL_C_API int32_t pl_stream_drain(pl_device_t dev, uint32_t deadline_ms);
/* One datagram. peer is "host:port", or null for the device that was connected to. */
PL_C_API int32_t pl_datagram_send(pl_device_t dev, const uint8_t* data, size_t len, const char* peer, uint32_t deadline_ms);
/* out_peer can be null. If the datagram is longer than cap, the rest of it is lost. */
PL_C_API int32_t pl_datagram_receive(pl_device_t dev, uint8_t* buf, size_t cap, size_t* out_len,
                                     char* out_peer, size_t peer_cap, uint32_t deadline_ms);
/*
 * What a device can do besides passing bytes on. A serial port knows get_modem_lines, set_modem_lines ({"dtr": true,
 * "rts": false}), send_break ({"duration_ms": 250}, at most 5000) and set_line_settings ({"baud_rate": 9600}, also
 * data_bits, parity, stop_bits and flow_control). args_json can be null. The action has been carried out even if its
 * answer does not fit; out_json and inout_len can both be null for one whose answer does not matter.
 */
PL_C_API int32_t pl_device_query_json(pl_device_t dev, const char* action, const char* args_json,
                                      char* out_json, size_t* inout_len, uint32_t deadline_ms);

/* Device session (Section 3.6) */
PL_C_API int32_t pl_session_create(pl_context_t ctx, pl_device_t dev, const char* profile_id, pl_session_t* out_session);
PL_C_API void    pl_session_destroy(pl_session_t session);
PL_C_API int32_t pl_session_command(pl_session_t session, const char* cmd, bool idempotent,
                                    char* out_reply, size_t* inout_len, uint32_t deadline_ms);
PL_C_API int32_t pl_session_download(pl_session_t session, const uint8_t* payload, size_t len,
                                     uint32_t chunk_bytes, uint32_t pace_ms, uint32_t deadline_ms);
PL_C_API int32_t pl_session_poll_unsolicited(pl_session_t session, char* out_line, size_t* inout_len);
PL_C_API int32_t pl_session_check_liveness(pl_session_t session, uint32_t deadline_ms);

/* BLE Wi-Fi Provisioning Service */
PL_C_API int32_t pl_ble_prov_get_status_json(pl_device_t dev, char* out_json, size_t* inout_len, uint32_t deadline_ms);
PL_C_API int32_t pl_ble_prov_scan_json(pl_device_t dev, char* out_json, size_t* inout_len, uint32_t deadline_ms);
PL_C_API int32_t pl_ble_prov_set_config(pl_device_t dev, const char* ssid, const char* passphrase,
                                        uint32_t security_type, uint32_t deadline_ms);
PL_C_API int32_t pl_ble_prov_forget_config(pl_device_t dev, uint32_t deadline_ms);

/* Diagnostics ring buffer polling */
PL_C_API int32_t pl_diag_poll_json(pl_context_t ctx, size_t max_events, char* out_json, size_t* inout_len);
/* What failed last in the calling thread, or in any thread if nothing has failed in this one. */
PL_C_API void    pl_last_error_json(pl_context_t ctx, char* out_json, size_t* inout_len);

#ifdef __cplusplus
}
#endif

#endif /* PL_C_API_H */
