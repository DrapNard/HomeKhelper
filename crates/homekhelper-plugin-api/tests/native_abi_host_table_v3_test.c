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
    static const uint8_t allowed_resource[] = "app:media";
    static const uint8_t allowed_action[] = "app.view";
    static const uint8_t denied_resource[] = "share:private";
    static const uint8_t denied_action[] = "share.connect";
    homekhelper_plugin_authorization_decision_v1_t decisions[] = {
        {{allowed_resource, sizeof(allowed_resource) - 1},
         {allowed_action, sizeof(allowed_action) - 1}, 1},
        {{denied_resource, sizeof(denied_resource) - 1},
         {denied_action, sizeof(denied_action) - 1}, 0},
    };
    homekhelper_plugin_authorization_table_v1_t authorization = {
        HOMEKHELPER_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        (uint32_t)sizeof(homekhelper_plugin_authorization_table_v1_t),
        2,
        decisions,
    };
    homekhelper_plugin_host_functions_v3_t host = {
        HOMEKHELPER_PLUGIN_HOST_ABI_V3,
        (uint32_t)sizeof(homekhelper_plugin_host_functions_v3_t),
        HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG |
            HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME |
            HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
        log_noop,
        unix_time_noop,
        &authorization,
    };

    assert(homekhelper_plugin_host_functions_v3_validate(&host) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(homekhelper_plugin_host_functions_v3_can(
               &host, allowed_resource, sizeof(allowed_resource) - 1,
               allowed_action, sizeof(allowed_action) - 1) == 1);
    assert(homekhelper_plugin_host_functions_v3_can(
               &host, denied_resource, sizeof(denied_resource) - 1,
               denied_action, sizeof(denied_action) - 1) == 0);
    assert(homekhelper_plugin_host_functions_v3_can(
               &host, (const uint8_t *)"app:unknown", 11,
               allowed_action, sizeof(allowed_action) - 1) == 0);

    homekhelper_plugin_authorization_table_v1_t empty = {
        HOMEKHELPER_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        (uint32_t)sizeof(homekhelper_plugin_authorization_table_v1_t),
        0,
        NULL,
    };
    host.authorization = &empty;
    assert(homekhelper_plugin_host_functions_v3_validate(&host) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(homekhelper_plugin_host_functions_v3_can(
               &host, allowed_resource, sizeof(allowed_resource) - 1,
               allowed_action, sizeof(allowed_action) - 1) == 0);

    host.capabilities = HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS;
    host.log = NULL;
    host.unix_time_ms = NULL;
    assert(homekhelper_plugin_host_functions_v3_validate(&host) ==
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    assert(homekhelper_plugin_host_functions_v3_supports(
               &host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS) == 1);
    assert(homekhelper_plugin_host_functions_v3_supports(
               &host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_LOG) == 0);
    assert(homekhelper_plugin_host_functions_v3_supports(
               &host, HOMEKHELPER_PLUGIN_HOST_CAPABILITY_UNIX_TIME) == 0);

    host.log = log_noop;
    assert(homekhelper_plugin_host_functions_v3_validate(&host) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    host.log = NULL;

    decisions[0].allowed = 2;
    authorization.decision_count = 1;
    host.authorization = &authorization;
    assert(homekhelper_plugin_host_functions_v3_validate(&host) !=
           HOMEKHELPER_PLUGIN_CALLBACK_OK_V1);
    return 0;
}
