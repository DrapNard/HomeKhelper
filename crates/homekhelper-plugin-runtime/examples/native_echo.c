#include "homekhelper_plugin_v1.h"

#include <string.h>

static int32_t initialize(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }
static int32_t start(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }
static int32_t stop(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke(const homekhelper_plugin_request_v1 *request,
                      homekhelper_plugin_response_v1 *response,
                      uint8_t *output, size_t output_capacity) {
    static const uint8_t operation[] = "echo";

    if (request == NULL || response == NULL || request->struct_size != sizeof(*request) ||
        response->struct_size != sizeof(*response)) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    *response = homekhelper_plugin_response_v1_make();
    if (request->operation.len != sizeof(operation) - 1 || request->operation.ptr == NULL ||
        memcmp(request->operation.ptr, operation, sizeof(operation) - 1) != 0) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    if (request->payload.len > output_capacity ||
        (request->payload.len > 0 && (request->payload.ptr == NULL || output == NULL))) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }

    if (request->payload.len > 0) {
        memcpy(output, request->payload.ptr, request->payload.len);
    }
    response->status = 0;
    response->payload_len = request->payload.len;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static const homekhelper_plugin_descriptor_v1_t descriptor = {
    HOMEKHELPER_PLUGIN_ABI_V1,
    sizeof(homekhelper_plugin_descriptor_v1_t),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("example.native-echo"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("Native Echo Example"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("1.0.0"),
    { initialize, start, stop },
};

static const homekhelper_plugin_operations_v1_t operations = {
    HOMEKHELPER_PLUGIN_ABI_V1,
    sizeof(homekhelper_plugin_operations_v1_t),
    invoke,
};

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_descriptor_v1_t *
homekhelper_plugin_descriptor_v1(void) {
    return &descriptor;
}

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v1_t *
homekhelper_plugin_operations_v1(void) {
    return &operations;
}
