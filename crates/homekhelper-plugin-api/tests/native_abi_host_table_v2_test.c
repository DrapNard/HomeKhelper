#include "homekhelper_plugin_v1.h"

#include <assert.h>

static int32_t log_noop(uint32_t level, const uint8_t *message, size_t message_len) {
    (void)level;
    (void)message;
    (void)message_len;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

static int32_t unix_time_noop(uint64_t *output) {
    if (output == NULL) {
        return HOMEKHELPER_PLUGIN_CALLBACK_ERROR_V1;
    }
    *output = 0;
    return HOMEKHELPER_PLUGIN_CALLBACK_OK_V1;
}

int main(void) {
    homekhelper_plugin_host_functions_v2_t host =
        homekhelper_plugin_host_functions_v2_make(
            HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG |
                HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
            log_noop, unix_time_noop);
    assert(homekhelper_plugin_host_functions_v2_validate(&host) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(homekhelper_plugin_host_functions_v2_supports(
               &host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG));
    assert(homekhelper_plugin_host_functions_v2_supports(
               &host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME));
    assert(!homekhelper_plugin_host_functions_v2_supports(&host, UINT64_C(4)));

    homekhelper_plugin_host_functions_v2_t invalid = host;
    invalid.capabilities |= UINT64_C(4);
    assert(homekhelper_plugin_host_functions_v2_validate(&invalid) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);

    invalid = host;
    invalid.unix_time_ms = NULL;
    assert(homekhelper_plugin_host_functions_v2_validate(&invalid) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);

    invalid = host;
    invalid.struct_size -= 1;
    assert(homekhelper_plugin_host_functions_v2_validate(&invalid) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);

    assert(homekhelper_plugin_host_functions_v2_validate(NULL) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    return 0;
}
