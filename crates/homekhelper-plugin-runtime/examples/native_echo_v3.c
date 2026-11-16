#include "homekhelper_plugin_v1.h"

#include <string.h>

static int32_t lifecycle(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke_v3(const homekhelper_plugin_host_functions_v2_t *host,
                         const homekhelper_plugin_request_v1 *request,
                         homekhelper_plugin_response_v1 *response, uint8_t *output,
                         size_t output_capacity) {
    uint64_t now_ms = 0;
    if (homekhelper_plugin_host_functions_v2_validate(host) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        request == NULL || response == NULL || request->operation.ptr == NULL ||
        request->operation.len != 4 || memcmp(request->operation.ptr, "echo", 4) != 0 ||
        !homekhelper_plugin_host_functions_v2_supports(
            host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG) ||
        !homekhelper_plugin_host_functions_v2_supports(
            host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME) ||
        host->unix_time_ms(&now_ms) != 0 || now_ms == 0 ||
        request->payload.len > output_capacity ||
        (request->payload.len != 0 && (request->payload.ptr == NULL || output == NULL))) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    static const uint8_t message[] = "native v3 invoked";
    if (host->log(HOMEKHELPER_PLUGIN_LOG_INFO_V1, message, sizeof(message) - 1) != 0) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    if (request->payload.len != 0) {
        memcpy(output, request->payload.ptr, request->payload.len);
    }
    response->status = 0;
    response->payload_len = request->payload.len;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static const homekhelper_plugin_descriptor_v1_t descriptor = {
    HOMEKHELPER_PLUGIN_ABI_V1,
    sizeof(homekhelper_plugin_descriptor_v1_t),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("example.native-v3-echo"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("Native V3 Echo"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("1.0.0"),
    {lifecycle, lifecycle, lifecycle},
};

static const homekhelper_plugin_operations_v3_t operations = {
    HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V3,
    sizeof(homekhelper_plugin_operations_v3_t),
    invoke_v3,
};

const homekhelper_plugin_descriptor_v1_t *homekhelper_plugin_descriptor_v1(void) {
    return &descriptor;
}

const homekhelper_plugin_operations_v3_t *homekhelper_plugin_operations_v3(void) {
    return &operations;
}
