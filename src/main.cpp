#include "recap/node.hpp"
#include "recap/types.hpp"

#include <csignal>
#include <signal.h>
#include <string>

namespace {

recap::NodeRuntime* g_runtime = nullptr;

void handle_signal(int /*sig*/) {
    if (g_runtime != nullptr) {
        g_runtime->request_stop();
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        return 2;
    }

    recap::NodeConfig config;
    std::string error;
    if (!recap::load_node_config(argv[1], config, error)) {
        return 2;
    }

    recap::NodeRuntime runtime(config);
    if (!runtime.init(error)) {
        return 1;
    }

    g_runtime = &runtime;
    struct sigaction sa {};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    ::sigaction(SIGINT, &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);

    const int rc = runtime.run();
    g_runtime = nullptr;
    return rc;
}
