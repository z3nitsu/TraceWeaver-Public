#if defined(_WIN32)
#define TW_PLUGIN_EXPORT __declspec(dllexport)
#else
#define TW_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

TW_PLUGIN_EXPORT unsigned int traceweaver_plugin_marker(void) {
    return 42;
}
