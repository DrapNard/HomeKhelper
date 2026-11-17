#include "homekhelper_plugin_v1.h"

static int32_t lifecycle() { return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1; }

static int32_t invoke(const homekhelper_plugin_request_v1 *request,
                      homekhelper_plugin_response_v1 *response, uint8_t *output,
                      size_t output_capacity) {
    (void)request;
    (void)output;
    (void)output_capacity;
    *response = homekhelper_plugin_response_v1_make();
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static int32_t invoke_v2(const homekhelper_plugin_host_functions_v1_t *host,
                         const homekhelper_plugin_request_v1 *request,
                         homekhelper_plugin_response_v1 *response, uint8_t *output,
                         size_t output_capacity) {
    (void)host;
    return invoke(request, response, output, output_capacity);
}

static int32_t host_log(uint32_t level, const uint8_t *message, size_t message_len) {
    (void)level;
    (void)message;
    (void)message_len;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static int32_t host_time_ms(uint64_t *output) {
    (void)output;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static int32_t invoke_v3(const homekhelper_plugin_host_functions_v2_t *host,
                         const homekhelper_plugin_request_v1 *request,
                         homekhelper_plugin_response_v1 *response, uint8_t *output,
                         size_t output_capacity) {
    (void)host;
    return invoke(request, response, output, output_capacity);
}

static int32_t invoke_v4(const homekhelper_plugin_host_functions_v3_t *host,
                         const homekhelper_plugin_request_v1 *request,
                         homekhelper_plugin_response_v1 *response, uint8_t *output,
                         size_t output_capacity) {
    (void)host;
    return invoke(request, response, output, output_capacity);
}

int main() {
    const uint8_t payload[] = {1, 2, 3};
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
    const homekhelper_plugin_host_functions_v1_t host =
        homekhelper_plugin_host_functions_v1_make(host_log);
    const homekhelper_plugin_operations_v2_t operations_v2 =
        homekhelper_plugin_operations_v2_make(invoke_v2);
    const homekhelper_plugin_host_functions_v2_t host_v2 =
        homekhelper_plugin_host_functions_v2_make(
            HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG |
                HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
            host_log, host_time_ms);
    const homekhelper_plugin_operations_v3_t operations_v3 =
        homekhelper_plugin_operations_v3_make(invoke_v3);
    const homekhelper_plugin_operations_v4_t operations_v4 =
        homekhelper_plugin_operations_v4_make(invoke_v4);
    const homekhelper_plugin_response_v1 response = homekhelper_plugin_response_v1_make();
    uint8_t response_buffer[sizeof(payload)] = {0};
    homekhelper_plugin_response_v1 writable_response =
        homekhelper_plugin_response_v1_make();
    const int32_t request_valid = homekhelper_plugin_request_v1_validate(&request);
    const int32_t operation_matches = homekhelper_plugin_request_v1_operation_is(
        &request, id.ptr, id.len);
    const int32_t response_written = homekhelper_plugin_response_v1_write(
        &writable_response, response_buffer, sizeof(response_buffer), 0,
        payload, sizeof(payload));
    return request.struct_size == sizeof(request) &&
                   request_valid == HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 &&
                   operation_matches == 1 &&
                   response_written == HOMEKHELPER_PLUGIN_CALLBACK_OK_V1 &&
                   descriptor.abi_version == HOMEKHELPER_PLUGIN_ABI_V1 &&
                   descriptor.struct_size == sizeof(descriptor) &&
                   operations.struct_size == sizeof(operations) &&
                   host.abi_version == HOMEKHELPER_PLUGIN_HOST_ABI_V1 &&
                   host.struct_size == sizeof(host) &&
                   operations_v2.abi_version == HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V2 &&
                   operations_v2.struct_size == sizeof(operations_v2) &&
                   host_v2.abi_version == HOMEKHELPER_PLUGIN_HOST_ABI_V2 &&
                   host_v2.struct_size == sizeof(host_v2) &&
                   operations_v3.abi_version == HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V3 &&
                   operations_v3.struct_size == sizeof(operations_v3) &&
                   operations_v4.abi_version == HOMEKHELPER_PLUGIN_OPERATIONS_ABI_V4 &&
                   operations_v4.struct_size == sizeof(operations_v4) &&
                   response.struct_size == sizeof(response)
               ? 0
               : 1;
}
