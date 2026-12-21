#include "core/cli.hpp"
#include "util/bytes.hpp"

#include <exception>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    try {
        std::vector<std::string> args;
        args.reserve(static_cast<size_t>(argc > 1 ? argc - 1 : 0));
        for (int i = 1; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }
        return warden::run_cli(args);
    } catch (const std::exception& ex) {
        std::cerr << "warden: error: " << warden::sanitize_terminal_string(ex.what()) << "\n";
        return 3;
    } catch (...) {
        std::cerr << "warden: error: unexpected fatal error\n";
        return 3;
    }
}
