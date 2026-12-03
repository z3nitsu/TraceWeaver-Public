#define _DEFAULT_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((visibility("default"), noinline))
uint32_t traceweaver_smoke_selected(uint64_t value) {
    return (uint32_t)(value ^ (value >> 32));
}

__attribute__((visibility("default")))
uint32_t traceweaver_smoke_data = 7;

#if defined(__GLIBC__)
static uint32_t (*resolve_smoke_ifunc(void))(uint64_t) {
    return traceweaver_smoke_selected;
}

uint32_t traceweaver_smoke_ifunc(uint64_t value)
    __attribute__((ifunc("resolve_smoke_ifunc")));
#endif

int main(int argc, char **argv) {
    static const char expected[] = "space ' \" ; $PIPE| newline\n";
    if (argc != 4 || strcmp(argv[3], expected) != 0) {
        fputs("invalid smoke arguments\n", stderr);
        return 2;
    }
    if (strcmp(argv[1], "call") == 0) {
        (void)traceweaver_smoke_selected(UINT64_C(0x20000000000001));
    } else if (strcmp(argv[1], "zero-call") != 0
               && strcmp(argv[1], "cancel") != 0
               && strcmp(argv[1], "timeout") != 0) {
        fputs("invalid smoke mode\n", stderr);
        return 3;
    }
    void *plugin = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (plugin == NULL) {
        fputs("unable to load smoke plugin\n", stderr);
        return 4;
    }
    sleep(strcmp(argv[1], "cancel") == 0 || strcmp(argv[1], "timeout") == 0 ? 5 : 1);
    dlclose(plugin);
    return 0;
}
