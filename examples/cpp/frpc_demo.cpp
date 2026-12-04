/*
 * Minimal RAII wrapper over libfrpc, and a demonstration of the C ABI.
 *
 * Build:
 *   cargo build --release
 *   g++ -std=c++17 -Iinclude examples/cpp/frpc_demo.cpp
 *       -Ltarget/release -lfrpc -Wl,-rpath,$PWD/target/release -o /tmp/frpc_demo
 * Run:
 *   /tmp/frpc_demo examples/client.json
 */

#include "frpc.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

std::string read_file(const char* path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error(std::string("cannot open ") + path);
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

class Frpc {
public:
    explicit Frpc(const std::string& json) : handle_(frpc_new(json.c_str())) {
        if (!handle_) {
            throw std::runtime_error(frpc_last_error());
        }
    }

    ~Frpc() {
        if (handle_) {
            frpc_free(handle_);
        }
    }

    Frpc(const Frpc&) = delete;
    Frpc& operator=(const Frpc&) = delete;

    void start() {
        if (frpc_start(handle_) != 0) {
            throw std::runtime_error(frpc_last_error());
        }
    }

    std::string status() const {
        char* raw = frpc_status_json(handle_);
        if (!raw) {
            throw std::runtime_error(frpc_last_error());
        }
        std::string out(raw);
        frpc_string_free(raw);
        return out;
    }

private:
    FrpcHandle* handle_;
};

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        std::fprintf(stderr, "usage: %s client.json [seconds]\n", argv[0]);
        return 2;
    }
    const int seconds = argc == 3 ? std::atoi(argv[2]) : 2;

    try {
        Frpc client(read_file(argv[1]));
        client.start();
        std::printf("frpc started: %s\n", client.status().c_str());
        std::this_thread::sleep_for(std::chrono::seconds(seconds));
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
