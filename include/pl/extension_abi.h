#ifndef PL_EXTENSION_ABI_H
#define PL_EXTENSION_ABI_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * PeripheralLink Public Transport Provider Extension ABI (v1).
 *
 * All six built-in transport families (serial, usb, parallel, bluetooth,
 * ethernet, wifi) and all out-of-tree dynamic provider plugins register
 * through this exact public ABI with zero private core access.
 */

#define PL_EXTENSION_ABI_VERSION_V1 UINT32_C(1)
#define PL_EXTENSION_ABI_VERSION_V2 UINT32_C(2)
#define PL_EXTENSION_ABI_VERSION    PL_EXTENSION_ABI_VERSION_V2
#define PL_PLUGIN_ENTRY_SYMBOL      "pl_provider_v1_init"

/* Fidelity level bitmask */
#define PL_FIDELITY_V0 UINT32_C(0x00)
#define PL_FIDELITY_V1 UINT32_C(0x02) /* In-process behavioral model */
#define PL_FIDELITY_V2 UINT32_C(0x04) /* Out-of-process user-mode sim */
#define PL_FIDELITY_V3 UINT32_C(0x08) /* OS-visible virtual device */
#define PL_FIDELITY_V4 UINT32_C(0x10) /* Emulated bus/controller */
#define PL_FIDELITY_V5 UINT32_C(0x20) /* Physical hardware */

/* Canonical cross-ABI error codes */
typedef enum PlStatus {
    PL_OK                    =   0,
    PL_ERR_INVALID_ARG       =  -1,
    PL_ERR_NOT_FOUND         =  -2,
    PL_ERR_ALREADY_OPEN      =  -3,
    PL_ERR_NOT_OPEN          =  -4,
    PL_ERR_TIMEOUT           =  -5,
    PL_ERR_CANCELLED         =  -6,
    PL_ERR_BUSY              =  -7,
    PL_ERR_PERMISSION_DENIED =  -8,
    PL_ERR_IO                =  -9,
    PL_ERR_DISCONNECTED      = -10,
    PL_ERR_STALLED           = -11,
    PL_ERR_UNSUPPORTED       = -12,
    PL_ERR_BUFFER_TOO_SMALL  = -13,
    PL_ERR_SCHEMA_INVALID    = -14,
    PL_ERR_PROTOCOL          = -15,
    PL_ERR_SECURITY          = -16,
    PL_ERR_RESOURCE_LIMIT    = -17,
    PL_ERR_VERSION_MISMATCH  = -18,
    PL_ERR_FLOW_DEADLOCK     = -19,
    PL_ERR_DEVICE_REMOVED    = -20,
    PL_ERR_INTERNAL          = -99
} PlStatus;

/* Diagnostic severity levels */
typedef enum PlDiagLevel {
    PL_DIAG_TRACE    = 0,
    PL_DIAG_DEBUG    = 1,
    PL_DIAG_INFO     = 2,
    PL_DIAG_WARN     = 3,
    PL_DIAG_ERROR    = 4,
    PL_DIAG_CRITICAL = 5
} PlDiagLevel;

typedef void* PlTransportHandle;

/* Cooperative cancellation check callback for C plugin operations */
typedef bool (*PlCancelCheckFn)(void* cancel_ctx);

/* Host services provided to plugins at init time */
typedef struct PlHostApiV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    void* host_ctx;

    void (*emit_diagnostic)(void* host_ctx,
                            int32_t level,
                            const char* source,
                            const char* operation,
                            int32_t pl_error,
                            int64_t os_error,
                            uint64_t request_id,
                            const char* device_id,
                            const char* message);

    int32_t (*validate_json_schema)(void* host_ctx,
                                    const char* schema_json,
                                    const char* instance_json,
                                    char* err_buf,
                                    size_t err_cap);

    int64_t (*clock_now_ns)(void* host_ctx);
} PlHostApiV1;

/* Capability vtables (NULL if transport does not implement that capability) */

typedef struct PlDeviceVTableV1 {
    int32_t (*open)(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*close)(PlTransportHandle h);
    int32_t (*reset)(PlTransportHandle h, uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*get_info_json)(PlTransportHandle h, char* out_json, size_t* inout_len);
    int32_t (*get_state)(PlTransportHandle h); /* 0=Disconnected,1=Connected,2=Unverified,3=Faulted */
} PlDeviceVTableV1;

typedef struct PlStreamVTableV1 {
    int32_t (*write)(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                     uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*read)(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_read,
                    uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*drain)(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*flush)(PlTransportHandle h, int64_t* out_os_err);
    int32_t (*available)(PlTransportHandle h, size_t* out_bytes);
} PlStreamVTableV1;

typedef struct PlDatagramVTableV1 {
    int32_t (*send_to)(PlTransportHandle h, const uint8_t* data, size_t len, const char* peer_addr,
                       uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*recv_from)(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_len,
                         char* out_peer, size_t peer_cap, uint32_t deadline_ms, int64_t* out_os_err);
    size_t  (*max_datagram_size)(PlTransportHandle h);
} PlDatagramVTableV1;

typedef struct PlMessageVTableV1 {
    int32_t (*transact)(PlTransportHandle h, const char* req_meta_json, const uint8_t* req_body, size_t req_len,
                        char* resp_meta_json, size_t* inout_meta_len, uint8_t* resp_body, size_t* inout_body_len,
                        uint32_t deadline_ms, int64_t* out_os_err);
} PlMessageVTableV1;

typedef struct PlWriteOnlySinkVTableV1 {
    int32_t (*write_sink)(PlTransportHandle h, const uint8_t* data, size_t len, size_t* out_written,
                          uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*drain_sink)(PlTransportHandle h, uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
} PlWriteOnlySinkVTableV1;

typedef struct PlUsbEndpointVTableV1 {
    int32_t (*get_descriptors_json)(PlTransportHandle h, char* out_json, size_t* inout_len);
    int32_t (*claim_interface)(PlTransportHandle h, uint8_t iface_num, uint8_t alt_setting);
    int32_t (*release_interface)(PlTransportHandle h, uint8_t iface_num);
    int32_t (*control_transfer)(PlTransportHandle h, uint8_t bm_req_type, uint8_t b_req,
                                uint16_t w_value, uint16_t w_index,
                                uint8_t* data, uint16_t w_length, size_t* out_actual,
                                uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*bulk_transfer)(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                             size_t* out_actual, uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*interrupt_transfer)(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                                  size_t* out_actual, uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*clear_halt)(PlTransportHandle h, uint8_t endpoint, int64_t* out_os_err);
} PlUsbEndpointVTableV1;

/* Cancel-aware USB endpoint vtable (new table in ABI v2; V1 above is unchanged from v0.1.2). */
typedef struct PlUsbEndpointVTableV2 {
    uint32_t struct_size; /* Must equal sizeof(PlUsbEndpointVTableV2) */
    uint32_t reserved;    /* Must be 0 */
    int32_t (*get_descriptors_json)(PlTransportHandle h, char* out_json, size_t* inout_len);
    int32_t (*claim_interface)(PlTransportHandle h, uint8_t iface_num, uint8_t alt_setting);
    int32_t (*release_interface)(PlTransportHandle h, uint8_t iface_num);
    int32_t (*control_transfer)(PlTransportHandle h, uint8_t bm_req_type, uint8_t b_req,
                                uint16_t w_value, uint16_t w_index,
                                uint8_t* data, uint16_t w_length, size_t* out_actual,
                                uint32_t deadline_ms, PlCancelCheckFn cancel_fn, void* cancel_ctx,
                                int64_t* out_os_err);
    int32_t (*bulk_transfer)(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                             size_t* out_actual, uint32_t deadline_ms,
                             PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*interrupt_transfer)(PlTransportHandle h, uint8_t endpoint, uint8_t* data, size_t len,
                                  size_t* out_actual, uint32_t deadline_ms,
                                  PlCancelCheckFn cancel_fn, void* cancel_ctx, int64_t* out_os_err);
    int32_t (*clear_halt)(PlTransportHandle h, uint8_t endpoint, int64_t* out_os_err);
} PlUsbEndpointVTableV2;

typedef struct PlGattAttributeVTableV1 {
    int32_t (*discover_services_json)(PlTransportHandle h, char* out_json, size_t* inout_len, uint32_t deadline_ms);
    int32_t (*read_char)(PlTransportHandle h, const char* svc_uuid, const char* char_uuid,
                         uint8_t* out_buf, size_t* inout_len, uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*write_char)(PlTransportHandle h, const char* svc_uuid, const char* char_uuid,
                          const uint8_t* data, size_t len, bool with_response, uint32_t deadline_ms, int64_t* out_os_err);
    int32_t (*poll_notification)(PlTransportHandle h, char* out_char_uuid, size_t uuid_cap,
                                 uint8_t* out_buf, size_t* inout_len, uint32_t deadline_ms);
    int32_t (*get_security_level)(PlTransportHandle h, uint32_t* out_level, bool* out_encrypted, bool* out_authenticated);
    int32_t (*replace_bond)(PlTransportHandle h, uint32_t deadline_ms, int64_t* out_os_err);
} PlGattAttributeVTableV1;

typedef struct PlRawFrameVTableV1 {
    int32_t (*send_frame)(PlTransportHandle h, const uint8_t* frame, size_t len, uint16_t vlan_tci, uint32_t deadline_ms);
    int32_t (*recv_frame)(PlTransportHandle h, uint8_t* buf, size_t cap, size_t* out_len, uint16_t* out_vlan_tci, uint32_t deadline_ms);
    uint32_t (*mtu)(PlTransportHandle h);
} PlRawFrameVTableV1;

typedef struct PlManagementVTableV1 {
    int32_t (*query_json)(PlTransportHandle h, const char* action, const char* args_json,
                          char* out_json, size_t* inout_len, uint32_t deadline_ms);
} PlManagementVTableV1;

/* Complete provider descriptor registered with the core SDK */
typedef struct PlProviderDescriptorV1 {
    uint32_t struct_size;
    uint32_t abi_version;
    const char* provider_id;
    const char* transport_kind;
    const char* display_name;
    const char* version;
    const char* const* uri_schemes;   /* Null-terminated */
    const char* const* capabilities;  /* Null-terminated */
    const char* config_schema_json;   /* JSON Schema Draft 2020-12 */
    uint32_t supported_fidelity_mask;
    void* provider_ctx;

    int32_t (*parse_uri)(void* ctx, const char* uri, char* out_json_cfg, size_t* inout_len);
    int32_t (*validate_config)(void* ctx, const char* json_cfg, char* err_buf, size_t err_cap);
    int32_t (*create_instance)(void* ctx, const char* json_cfg, PlTransportHandle* out_handle);
    void    (*destroy_instance)(void* ctx, PlTransportHandle handle);
    int32_t (*discover)(void* ctx, const char* filter_json, char* out_devices_json, size_t* inout_len);
    int32_t (*shutdown)(void* ctx);

    const PlDeviceVTableV1*        device_vtable;
    const PlStreamVTableV1*        stream_vtable;
    const PlDatagramVTableV1*      datagram_vtable;
    const PlMessageVTableV1*       message_vtable;
    const PlWriteOnlySinkVTableV1* sink_vtable;
    const PlUsbEndpointVTableV1*   usb_vtable;
    const PlGattAttributeVTableV1* gatt_vtable;
    const PlRawFrameVTableV1*      frame_vtable;
    const PlManagementVTableV1*    management_vtable;
    /* Added in ABI v2 (only read when abi_version >= PL_EXTENSION_ABI_VERSION_V2 and struct_size >= sizeof(PlProviderDescriptorV1)). */
    const PlUsbEndpointVTableV2*   usb_vtable_v2;
} PlProviderDescriptorV1;

typedef int32_t (*PlProviderV1InitFn)(const PlHostApiV1* host_api,
                                      PlProviderDescriptorV1* out_desc);

#ifdef __cplusplus
}
#endif

#endif /* PL_EXTENSION_ABI_H */
