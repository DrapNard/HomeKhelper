#include "homekhelper_plugin_v1.h"

#include <assert.h>

int main(void) {
    static const uint8_t operation[] = "write_text";
    static const uint8_t payload[] = {'o', 'k'};
    uint8_t output[4] = {0};
    homekhelper_plugin_request_v1 request = homekhelper_plugin_request_v1_make(
        homekhelper_abi_string_v1_make(operation, sizeof(operation) - 1),
        homekhelper_abi_bytes_v1_make(payload, sizeof(payload)));
    homekhelper_plugin_response_v1 response = homekhelper_plugin_response_v1_make();

    assert(homekhelper_plugin_request_v1_validate(&request) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(homekhelper_plugin_request_v1_operation_is(
               &request, (const uint8_t *)"write_text", 10) == 1);
    assert(homekhelper_plugin_request_v1_operation_is(
               &request, (const uint8_t *)"read_text", 9) == 0);
    assert(homekhelper_plugin_response_v1_write(
               &response, output, sizeof(output), 7, payload, sizeof(payload)) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(response.status == 7 && response.payload_len == sizeof(payload));
    assert(output[0] == 'o' && output[1] == 'k');

    response = homekhelper_plugin_response_v1_make();
    assert(homekhelper_plugin_response_v1_write(
               &response, output, 1, 0, payload, sizeof(payload)) ==
           HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1);
    assert(response.payload_len == 0);

    request.payload.ptr = NULL;
    assert(homekhelper_plugin_request_v1_validate(&request) ==
           HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1);
    request.payload.ptr = payload;
    request.operation.ptr = NULL;
    assert(homekhelper_plugin_request_v1_validate(&request) ==
           HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1);
    request.operation.ptr = operation;
    request.operation.len = (size_t)HOMEKHELPER_PLUGIN_MAX_OPERATION_ID_BYTES_V1 + 1;
    assert(homekhelper_plugin_request_v1_validate(&request) ==
           HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1);
    request.operation.len = sizeof(operation) - 1;
    request.payload.len = (size_t)HOMEKHELPER_PLUGIN_MAX_OPERATION_BYTES_V1 + 1;
    assert(homekhelper_plugin_request_v1_validate(&request) ==
           HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1);
    return 0;
}
