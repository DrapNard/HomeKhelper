#ifndef HOMEKHELPER_PLUGIN_V1_H
#define HOMEKHELPER_PLUGIN_V1_H

/*
 * Stable HomeKhelper native plugin ABI v1.
 *
 * Only fixed-width integers, size_t, pointers, and function pointers cross this boundary. The
 * plugin owns descriptor strings for the lifetime of its loaded library. Request and payload
 * pointers are borrowed only for the duration of invoke(); response bytes are written into the
 * host-owned output buffer. Native plugins are trusted code and are not sandboxed.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOMEKHELPER_PLUGIN_ABI_V1 UINT32_C(1)
#define HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V2 UINT32_C(2)
#define HOMEKHELPER_PLUGIN_HOST_ABI_V1 UINT32_C(1)
#define HOMEKHELPER_PLUGIN_HOST_ABI_V2 UINT32_C(2)
#define HOMEKHELPER_PLUGIN_HOST_ABI_V3 UINT32_C(3)
#define HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V3 UINT32_C(3)
#define HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V4 UINT32_C(4)
#define HOMEKHELPER_PLUGIN_AUTHORIZATION_TABLE_ABI_V1 UINT32_C(1)
#define HOMEKHELPER_PLUGIN_MAX_OPERATION_ID_BYTES_V1 UINT32_C(1024)
#define HOMEKHELPER_PLUGIN_MAX_OPERATION_BYTES_V1 UINT32_C(1048576)
#define HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG UINT64_C(1)
#define HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME UINT64_C(2)
#define HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS UINT64_C(4)
#define HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_DECISIONS UINT32_C(65)
#define HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_RESOURCE_BYTES UINT32_C(512)
#define HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_ACTION_BYTES UINT32_C(128)
#define HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V2 \
    (HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG | HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME)
#define HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V3 \
    (HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG | HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME | \
     HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS)
#define HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 INT32_C(0)
#define HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1 (-INT32_C(1))
#define HOMEKHELPER_PLUGIN_CALLBACK_PANIC_V1 (-INT32_C(127))
#define HOMEKHELPER_PLUGIN_DESCRIPTOR_V1_SYMBOL "homekhelper_plugin_descriptor_v1"
#define HOMEKHELPER_PLUGIN_OPERATIONS_V1_SYMBOL "homekhelper_plugin_operations_v1"
#define HOMEKHELPER_PLUGIN_OPERATIONS_V2_SYMBOL "homekhelper_plugin_operations_v2"
#define HOMEKHELPER_PLUGIN_OPERATIONS_V3_SYMBOL "homekhelper_plugin_operations_v3"
#define HOMEKHELPER_PLUGIN_OPERATIONS_V4_SYMBOL "homekhelper_plugin_operations_v4"
#define HOMEKHELPER_PLUGIN_LOG_ERROR_V1 UINT32_C(1)
#define HOMEKHELPER_PLUGIN_LOG_WARN_V1 UINT32_C(2)
#define HOMEKHELPER_PLUGIN_LOG_INFO_V1 UINT32_C(3)
#define HOMEKHELPER_PLUGIN_LOG_DEBUG_V1 UINT32_C(4)

#if defined(_WIN32)
#define HOMEKHELPER_PLUGIN_EXPORT __declspec(dllexport)
#else
#define HOMEKHELPER_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

typedef struct homekhelper_abi_string_v1 {
    const uint8_t *ptr;
    size_t len;
} homekhelper_abi_string_v1;

typedef struct homekhelper_abi_bytes_v1 {
    const uint8_t *ptr;
    size_t len;
} homekhelper_abi_bytes_v1;

/* Borrowed view constructors. The caller must keep each buffer alive through the ABI call. */
static inline homekhelper_abi_string_v1
homekhelper_abi_string_v1_make(const uint8_t *ptr, size_t len) {
    homekhelper_abi_string_v1 value;
    value.ptr = ptr;
    value.len = len;
    return value;
}

static inline homekhelper_abi_bytes_v1
homekhelper_abi_bytes_v1_make(const uint8_t *ptr, size_t len) {
    homekhelper_abi_bytes_v1 value;
    value.ptr = ptr;
    value.len = len;
    return value;
}

/* Use only with a string literal or a char array whose lifetime covers the library load. */
#define HOMEKHELPER_ABI_STRING_LITERAL_V1(value) \
    { (const uint8_t *)(value), sizeof(value) - 1 }

typedef int32_t (*homekhelper_plugin_lifecycle_v1_fn)(void);

typedef struct homekhelper_plugin_lifecycle_v1 {
    homekhelper_plugin_lifecycle_v1_fn init;
    homekhelper_plugin_lifecycle_v1_fn start;
    homekhelper_plugin_lifecycle_v1_fn stop;
} homekhelper_plugin_lifecycle_v1;

typedef struct homekhelper_plugin_descriptor_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_abi_string_v1 id;
    homekhelper_abi_string_v1 name;
    homekhelper_abi_string_v1 version;
    homekhelper_plugin_lifecycle_v1 lifecycle;
} homekhelper_plugin_descriptor_v1_t;

static inline homekhelper_plugin_descriptor_v1_t
homekhelper_plugin_descriptor_v1_make(homekhelper_abi_string_v1 id,
                                      homekhelper_abi_string_v1 name,
                                      homekhelper_abi_string_v1 version,
                                      homekhelper_plugin_lifecycle_v1 lifecycle) {
    homekhelper_plugin_descriptor_v1_t descriptor;
    descriptor.abi_version = HOMEKHELPER_PLUGIN_ABI_V1;
    descriptor.struct_size = (uint32_t)sizeof(descriptor);
    descriptor.id = id;
    descriptor.name = name;
    descriptor.version = version;
    descriptor.lifecycle = lifecycle;
    return descriptor;
}

typedef struct homekhelper_plugin_request_v1 {
    uint32_t struct_size;
    homekhelper_abi_string_v1 operation;
    homekhelper_abi_bytes_v1 payload;
} homekhelper_plugin_request_v1;

static inline homekhelper_plugin_request_v1
homekhelper_plugin_request_v1_make(homekhelper_abi_string_v1 operation,
                                   homekhelper_abi_bytes_v1 payload) {
    homekhelper_plugin_request_v1 request;
    request.struct_size = (uint32_t)sizeof(request);
    request.operation = operation;
    request.payload = payload;
    return request;
}

typedef struct homekhelper_plugin_response_v1 {
    uint32_t struct_size;
    int32_t status;
    size_t payload_len;
} homekhelper_plugin_response_v1;

static inline homekhelper_plugin_response_v1 homekhelper_plugin_response_v1_make(void) {
    homekhelper_plugin_response_v1 response;
    response.struct_size = (uint32_t)sizeof(response);
    response.status = 0;
    response.payload_len = 0;
    return response;
}

/* Validate borrowed request fields before reading them. Empty payloads may use a null pointer. */
static inline int32_t homekhelper_plugin_request_v1_validate(
    const homekhelper_plugin_request_v1 *request) {
    if (request == NULL || request->struct_size != (uint32_t)sizeof(*request) ||
        request->operation.ptr == NULL || request->operation.len == 0 ||
        request->operation.len > HOMEKHELPER_PLUGIN_MAX_OPERATION_ID_BYTES_V1 ||
        request->payload.len > HOMEKHELPER_PLUGIN_MAX_OPERATION_BYTES_V1 ||
        (request->payload.len != 0 && request->payload.ptr == NULL)) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    for (size_t index = 0; index < request->operation.len; ++index) {
        if (request->operation.ptr[index] > UINT8_C(0x7f)) {
            return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
        }
    }
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

/* Compare an operation id without reading beyond either bounded view. */
static inline int32_t homekhelper_plugin_request_v1_operation_is(
    const homekhelper_plugin_request_v1 *request,
    const uint8_t *operation,
    size_t operation_len) {
    if (homekhelper_plugin_request_v1_validate(request) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        operation == NULL || operation_len == 0 ||
        operation_len > HOMEKHELPER_PLUGIN_MAX_OPERATION_ID_BYTES_V1) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    return request->operation.len == operation_len &&
                   memcmp(request->operation.ptr, operation, operation_len) == 0
               ? 1
               : 0;
}

/* Write a response only when the host-provided capacity and ABI limit permit it. */
static inline int32_t homekhelper_plugin_response_v1_write(
    homekhelper_plugin_response_v1 *response,
    uint8_t *output,
    size_t output_capacity,
    int32_t status,
    const uint8_t *payload,
    size_t payload_len) {
    if (response == NULL || response->struct_size != (uint32_t)sizeof(*response) ||
        output_capacity > HOMEKHELPER_PLUGIN_MAX_OPERATION_BYTES_V1 ||
        payload_len > output_capacity ||
        payload_len > HOMEKHELPER_PLUGIN_MAX_OPERATION_BYTES_V1 ||
        (payload_len != 0 && (output == NULL || payload == NULL))) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    if (payload_len != 0) {
        memmove(output, payload, payload_len);
    }
    response->status = status;
    response->payload_len = payload_len;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

typedef int32_t (*homekhelper_plugin_operation_v1_fn)(
    const homekhelper_plugin_request_v1 *request,
    homekhelper_plugin_response_v1 *response,
    uint8_t *output,
    size_t output_capacity);

typedef struct homekhelper_plugin_operations_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_plugin_operation_v1_fn invoke;
} homekhelper_plugin_operations_v1_t;

/* Frozen host capability table passed to V2 operation callbacks. */
typedef int32_t (*homekhelper_plugin_host_log_v1_fn)(uint32_t level,
                                                     const uint8_t *message,
                                                     size_t message_len);

typedef struct homekhelper_plugin_host_functions_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_plugin_host_log_v1_fn log;
} homekhelper_plugin_host_functions_v1_t;

typedef int32_t (*homekhelper_plugin_host_unix_time_ms_v2_fn)(uint64_t *output);

/* V2 host table is additive; the frozen V1 layout must never be enlarged in place. */
typedef struct homekhelper_plugin_host_functions_v2 {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t capabilities;
    homekhelper_plugin_host_log_v1_fn log;
    homekhelper_plugin_host_unix_time_ms_v2_fn unix_time_ms;
} homekhelper_plugin_host_functions_v2_t;

typedef struct homekhelper_plugin_authorization_decision_v1 {
    homekhelper_abi_string_v1 resource;
    homekhelper_abi_string_v1 action;
    uint32_t allowed;
} homekhelper_plugin_authorization_decision_v1_t;

typedef struct homekhelper_plugin_authorization_table_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t decision_count;
    const homekhelper_plugin_authorization_decision_v1_t *decisions;
} homekhelper_plugin_authorization_table_v1_t;

/* V3 is invocation scoped: `authorization` and its entries expire when invoke returns. */
typedef struct homekhelper_plugin_host_functions_v3 {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t capabilities;
    homekhelper_plugin_host_log_v1_fn log;
    homekhelper_plugin_host_unix_time_ms_v2_fn unix_time_ms;
    const homekhelper_plugin_authorization_table_v1_t *authorization;
} homekhelper_plugin_host_functions_v3_t;

typedef int32_t (*homekhelper_plugin_operation_v4_fn)(
    const homekhelper_plugin_host_functions_v3_t *host,
    const homekhelper_plugin_request_v1 *request,
    homekhelper_plugin_response_v1 *response,
    uint8_t *output,
    size_t output_capacity);

typedef struct homekhelper_plugin_operations_v4 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_plugin_operation_v4_fn invoke;
} homekhelper_plugin_operations_v4_t;

typedef const homekhelper_plugin_operations_v4_t *(*homekhelper_plugin_operations_v4_fn)(void);

static inline homekhelper_plugin_operations_v4_t
homekhelper_plugin_operations_v4_make(homekhelper_plugin_operation_v4_fn invoke) {
    homekhelper_plugin_operations_v4_t operations;
    operations.abi_version = HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V4;
    operations.struct_size = (uint32_t)sizeof(operations);
    operations.invoke = invoke;
    return operations;
}

static inline int32_t homekhelper_plugin_authorization_table_v1_validate(
    const homekhelper_plugin_authorization_table_v1_t *table) {
    if (table == NULL || table->abi_version != HOMEKHELPER_PLUGIN_AUTHORIZATION_TABLE_ABI_V1 ||
        table->struct_size != (uint32_t)sizeof(*table) ||
        table->decision_count > HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_DECISIONS ||
        (table->decision_count != 0 && table->decisions == NULL)) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    for (uint32_t index = 0; index < table->decision_count; ++index) {
        const homekhelper_plugin_authorization_decision_v1_t *decision =
            &table->decisions[index];
        if (decision->resource.ptr == NULL || decision->resource.len == 0 ||
            decision->resource.len > HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_RESOURCE_BYTES ||
            decision->action.ptr == NULL || decision->action.len == 0 ||
            decision->action.len > HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_ACTION_BYTES ||
            decision->allowed > UINT32_C(1)) {
            return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
        }
        for (uint32_t prior = 0; prior < index; ++prior) {
            const homekhelper_plugin_authorization_decision_v1_t *other =
                &table->decisions[prior];
            if (other->resource.len == decision->resource.len &&
                other->action.len == decision->action.len &&
                other->resource.len <= HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_RESOURCE_BYTES &&
                other->action.len <= HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_ACTION_BYTES &&
                memcmp(other->resource.ptr, decision->resource.ptr, decision->resource.len) == 0 &&
                memcmp(other->action.ptr, decision->action.ptr, decision->action.len) == 0) {
                return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
            }
        }
    }
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static inline int32_t homekhelper_plugin_host_functions_v3_validate(
    const homekhelper_plugin_host_functions_v3_t *host) {
    const uint64_t authorization =
        HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS;
    if (host == NULL || host->abi_version != HOMEKHELPER_PLUGIN_HOST_ABI_V3 ||
        host->struct_size != (uint32_t)sizeof(*host) ||
        (host->capabilities & ~HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V3) != 0 ||
        (host->capabilities & authorization) == 0 ||
        (((host->capabilities & HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG) != 0) !=
         (host->log != NULL)) ||
        (((host->capabilities & HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME) != 0) !=
         (host->unix_time_ms != NULL)) ||
        homekhelper_plugin_authorization_table_v1_validate(host->authorization) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

/* Return true only for a known service declared by this invocation's host table. */
static inline int32_t homekhelper_plugin_host_functions_v3_supports(
    const homekhelper_plugin_host_functions_v3_t *host, uint64_t capability) {
    if (homekhelper_plugin_host_functions_v3_validate(host) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        capability == 0 ||
        (capability & ~HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V3) != 0) {
        return 0;
    }
    return (host->capabilities & capability) == capability;
}

/* Unknown or non-preauthorized resource/action pairs return denied (0). */
static inline int32_t homekhelper_plugin_host_functions_v3_can(
    const homekhelper_plugin_host_functions_v3_t *host,
    const uint8_t *resource,
    size_t resource_len,
    const uint8_t *action,
    size_t action_len) {
    if (homekhelper_plugin_host_functions_v3_validate(host) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        resource == NULL || resource_len == 0 ||
        resource_len > HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_RESOURCE_BYTES ||
        action == NULL || action_len == 0 ||
        action_len > HOMEKHELPER_PLUGIN_HOST_MAX_AUTHORIZATION_ACTION_BYTES) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    const homekhelper_plugin_authorization_table_v1_t *table = host->authorization;
    for (uint32_t index = 0; index < table->decision_count; ++index) {
        const homekhelper_plugin_authorization_decision_v1_t *decision =
            &table->decisions[index];
        if (decision->resource.len == resource_len && decision->action.len == action_len &&
            memcmp(decision->resource.ptr, resource, resource_len) == 0 &&
            memcmp(decision->action.ptr, action, action_len) == 0) {
            return decision->allowed == UINT32_C(1) ? 1 : 0;
        }
    }
    return 0;
}

/* Validate the negotiated table before a C plugin uses any callback. */
static inline int32_t homekhelper_plugin_host_functions_v2_validate(
    const homekhelper_plugin_host_functions_v2_t *host) {
    if (host == NULL || host->abi_version != HOMEKHELPER_PLUGIN_HOST_ABI_V2 ||
        host->struct_size != (uint32_t)sizeof(*host) ||
        (host->capabilities & ~HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V2) != 0 ||
        (host->capabilities & HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG) == 0 || host->log == NULL ||
        (((host->capabilities & HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME) != 0) !=
         (host->unix_time_ms != NULL))) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

/* Return true only for a known capability present in a valid callback-scoped table. */
static inline int32_t homekhelper_plugin_host_functions_v2_supports(
    const homekhelper_plugin_host_functions_v2_t *host, uint64_t capability) {
    if (homekhelper_plugin_host_functions_v2_validate(host) != HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        capability == 0 || (capability & ~HOMEKHELPER_PLUGIN_HOST_CAPABILITY_MASK_V2) != 0) {
        return 0;
    }
    return (host->capabilities & capability) == capability;
}

static inline homekhelper_plugin_host_functions_v2_t
homekhelper_plugin_host_functions_v2_make(uint64_t capabilities,
                                          homekhelper_plugin_host_log_v1_fn log,
                                          homekhelper_plugin_host_unix_time_ms_v2_fn unix_time_ms) {
    homekhelper_plugin_host_functions_v2_t host;
    host.abi_version = HOMEKHELPER_PLUGIN_HOST_ABI_V2;
    host.struct_size = (uint32_t)sizeof(host);
    host.capabilities = capabilities;
    host.log = log;
    host.unix_time_ms = unix_time_ms;
    return host;
}

static inline homekhelper_plugin_host_functions_v1_t
homekhelper_plugin_host_functions_v1_make(homekhelper_plugin_host_log_v1_fn log) {
    homekhelper_plugin_host_functions_v1_t host;
    host.abi_version = HOMEKHELPER_PLUGIN_HOST_ABI_V1;
    host.struct_size = (uint32_t)sizeof(host);
    host.log = log;
    return host;
}

typedef int32_t (*homekhelper_plugin_operation_v2_fn)(
    const homekhelper_plugin_host_functions_v1_t *host,
    const homekhelper_plugin_request_v1 *request,
    homekhelper_plugin_response_v1 *response,
    uint8_t *output,
    size_t output_capacity);

typedef struct homekhelper_plugin_operations_v2 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_plugin_operation_v2_fn invoke;
} homekhelper_plugin_operations_v2_t;

typedef int32_t (*homekhelper_plugin_operation_v3_fn)(
    const homekhelper_plugin_host_functions_v2_t *host,
    const homekhelper_plugin_request_v1 *request,
    homekhelper_plugin_response_v1 *response,
    uint8_t *output,
    size_t output_capacity);

typedef struct homekhelper_plugin_operations_v3 {
    uint32_t abi_version;
    uint32_t struct_size;
    homekhelper_plugin_operation_v3_fn invoke;
} homekhelper_plugin_operations_v3_t;

static inline homekhelper_plugin_operations_v3_t
homekhelper_plugin_operations_v3_make(homekhelper_plugin_operation_v3_fn invoke) {
    homekhelper_plugin_operations_v3_t operations;
    operations.abi_version = HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V3;
    operations.struct_size = (uint32_t)sizeof(operations);
    operations.invoke = invoke;
    return operations;
}

static inline homekhelper_plugin_operations_v2_t
homekhelper_plugin_operations_v2_make(homekhelper_plugin_operation_v2_fn invoke) {
    homekhelper_plugin_operations_v2_t operations;
    operations.abi_version = HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V2;
    operations.struct_size = (uint32_t)sizeof(operations);
    operations.invoke = invoke;
    return operations;
}

static inline homekhelper_plugin_operations_v1_t
homekhelper_plugin_operations_v1_make(homekhelper_plugin_operation_v1_fn invoke) {
    homekhelper_plugin_operations_v1_t operations;
    operations.abi_version = HOMEKHELPER_PLUGIN_ABI_V1;
    operations.struct_size = (uint32_t)sizeof(operations);
    operations.invoke = invoke;
    return operations;
}

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_descriptor_v1_t *
homekhelper_plugin_descriptor_v1(void);

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v1_t *
homekhelper_plugin_operations_v1(void);

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v2_t *
homekhelper_plugin_operations_v2(void);

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v3_t *
homekhelper_plugin_operations_v3(void);

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v4_t *
homekhelper_plugin_operations_v4(void);

#ifdef __cplusplus
}
#endif

#endif /* HOMEKHELPER_PLUGIN_V1_H */
