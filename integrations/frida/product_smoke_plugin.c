#include <stdint.h>

__attribute__((visibility("default")))
uint32_t traceweaver_smoke_plugin_marker(void) {
    return UINT32_C(0x57455645);
}
