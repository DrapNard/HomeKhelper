#include "homekhelper_plugin_v1.h"

static int32_t lifecycle(void) { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke(const homekhelper_plugin_request_v1 *request,
                      homekhelper_plugin_response_v1 *response, uint8_t *output,
                      size_t output_capacity) {
    (void)request;
    (void)output;
    (void)output_capacity;
    *response = homekhelper_plugin_response_v1_make();
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

int native_abi_header_smoke(void) {
    static const uint8_t payload[] = {1, 2, 3};
    const homekhelper_abi_string_v1 id = HOMEKHELPER_ABI_STRING_LITERAL_V1("sample.native");
    const homekhelper_abi_string_v1 name = HOMEKHELPER_ABI_STRING_LITERAL_V1("Sample");
    const homekhelper_abi_string_v1 version = HOMEKHELPER_ABI_STRING_LITERAL_V1("1.0.0");
    const homekhelper_abi_bytes_v1 bytes = homekhelper_abi_bytes_v1_make(payload, sizeof(payload));
    const homekhelper_plugin_request_v1 request =
        homekhelper_plugin_request_v1_make(id, bytes);
    const homekhelper_plugin_lifecycle_v1 lifecycle_table = {lifecycle, lifecycle, lifecycle};
    const homekhelper_plugin_descriptor_v1_t descriptor =
        homekhelper_plugin_descriptor_v1_make(id, name, version, lifecycle_table);
    const homekhelper_plugin_operations_v1_t operations =
        homekhelper_plugin_operations_v1_make(invoke);
    const homekhelper_plugin_response_v1 response = homekhelper_plugin_response_v1_make();
    return request.struct_size == sizeof(request) &&
                   descriptor.abi_version == HOMEKHELPER_PLUGIN_ABI_V1 &&
                   descriptor.struct_size == sizeof(descriptor) &&
                   operations.struct_size == sizeof(operations) &&
                   response.struct_size == sizeof(response)
               ? 0
               : 1;
}
