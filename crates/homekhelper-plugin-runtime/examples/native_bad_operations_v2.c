#include "homekhelper_plugin_v1.h"

static int32_t invoked = 0;

static int32_t initialize(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }
static int32_t start(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }
static int32_t stop(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke(const homekhelper_plugin_host_functions_v1_t *host,
                      const homekhelper_plugin_request_v1 *request,
                      homekhelper_plugin_response_v1 *response,
                      uint8_t *output, size_t output_capacity) {
    (void)host;
    (void)request;
    (void)response;
    (void)output;
    (void)output_capacity;
    invoked += 1;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static const homekhelper_plugin_descriptor_v1_t descriptor = {
    HOMEKHELPER_PLUGIN_ABI_V1,
    sizeof(homekhelper_plugin_descriptor_v1_t),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("example.bad-v2-abi"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("Bad V2 ABI Example"),
    HOMEKHELPER_ABI_STRING_LITERAL_V1("1.0.0"),
    { initialize, start, stop },
};

static const homekhelper_plugin_operations_v2_t operations = {
    HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V2 + UINT32_C(1),
    sizeof(homekhelper_plugin_operations_v2_t),
    invoke,
};

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_descriptor_v1_t *
homekhelper_plugin_descriptor_v1(void) {
    return &descriptor;
}

HOMEKHELPER_PLUGIN_EXPORT const homekhelper_plugin_operations_v2_t *
homekhelper_plugin_operations_v2(void) {
    return &operations;
}

HOMEKHELPER_PLUGIN_EXPORT int32_t homekhelper_plugin_test_invocation_count(void) {
    return invoked;
}
