#include "homekhelper_plugin_v1.h"

#include <string.h>

static int32_t lifecycle(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke_v4(const homekhelper_plugin_host_functions_v3_t *host,
                         const homekhelper_plugin_request_v1 *request,
                         homekhelper_plugin_response_v1 *response, uint8_t *output,
                         size_t output_capacity) {
    static const uint8_t resource[] = "file:/private";
    static const uint8_t action[] = "file.read";
    static const uint8_t unknown[] = "file:/not-preauthorized";
    static const uint8_t result[] = "{\"allowed\":true,\"missing\":false}";
    if (homekhelper_plugin_host_functions_v3_validate(host) !=
            HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 ||
        request == NULL || response == NULL || request->operation.ptr == NULL ||
        request->operation.len != 5 || memcmp(request->operation.ptr, "check", 5) != 0 ||
        output == NULL || output_capacity < sizeof(result) - 1 ||
        homekhelper_plugin_host_functions_v3_can(
            host, resource, sizeof(resource) - 1, action, sizeof(action) - 1) != 1 ||
        homekhelper_plugin_host_functions_v3_can(
            host, unknown, sizeof(unknown) - 1, action, sizeof(action) - 1) != 0) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    memcpy(output, result, sizeof(result) - 1);
    response->status = 0;
    response->payload_len = sizeof(result) - 1;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static const homekhelper_plugin_descriptor_v1_t descriptor = {
    HOMEKHELPER_PLUGIN_ABI_V1,
    sizeof(homekhelper_plugin_descriptor_v1_t),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("example.native-v4-policy"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("Native V4 Policy"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("1.0.0"),
    {lifecycle, lifecycle, lifecycle},
};

static const homekhelper_plugin_operations_v4_t operations = {
    HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V4,
    sizeof(homekhelper_plugin_operations_v4_t),
    invoke_v4,
};

const homekhelper_plugin_descriptor_v1_t *homekhelper_plugin_descriptor_v1(void) {
    return &descriptor;
}

const homekhelper_plugin_operations_v4_t *homekhelper_plugin_operations_v4(void) {
    return &operations;
}
