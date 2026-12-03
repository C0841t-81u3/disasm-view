// disasm-view — CLI disassembler built on Capstone with symbol resolution, CFG, and JSON/Text export

#include "disasm/engine.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

size_t argNum(const std::vector<std::string>& args, const std::string& flag, size_t def) {
    auto it = std::find(args.begin(), args.end(), flag);
    if (it != args.end() && (it + 1) != args.end()) return std::stoull(*(it + 1), nullptr, 0);
    return def;
}

std::string argStr(const std::vector<std::string>& args, const std::string& flag, const std::string& def) {
    auto it = std::find(args.begin(), args.end(), flag);
    if (it != args.end() && (it + 1) != args.end()) return *(it + 1);
    return def;
}

bool hasFlag(const std::vector<std::string>& args, const std::string& flag) {
    return std::find(args.begin(), args.end(), flag) != args.end();
}

void printUsage() {
    std::cout << "disasm-view — Capstone-powered disassembler & CFG analyzer\n\n"
                 "Usage:\n"
                 "  disasm-view <file> [--offset N] [--length N] [--arch x86|x64|arm|arm64]\n"
                 "                     [--base 0xADDR] [--cfg] [--export-txt FILE] [--export-json FILE]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help" || args[0] == "-h") {
        printUsage();
        return args.empty() ? 1 : 0;
    }

    try {
        std::string file = args[0];
        auto data = disasm::readFile(file);
        size_t offset = argNum(args, "--offset", 0);
        if (offset >= data.size()) throw std::runtime_error("--offset is past end of file");
        size_t length = argNum(args, "--length", data.size() - offset);
        uint64_t base = argNum(args, "--base", 0);
        std::string archName = argStr(args, "--arch", "x64");

        auto symbols = disasm::resolveElfSymbols(data);
        auto insns = disasm::disassembleBuffer(data, offset, length, base, archName);
        auto cfg = disasm::buildCfg(insns);

        if (insns.empty()) {
            std::cout << "(no instructions decoded — check --arch/--offset)\n";
        } else {
            bool showCfg = hasFlag(args, "--cfg");
            std::string textReport = disasm::exportTextReport(insns, symbols, showCfg ? &cfg : nullptr);
            std::cout << textReport << "\n" << insns.size() << " instruction(s), "
                      << cfg.blocks.size() << " basic block(s)\n";

            std::string txtOut = argStr(args, "--export-txt", "");
            if (!txtOut.empty()) {
                std::ofstream f(txtOut);
                if (!f) throw std::runtime_error("cannot write: " + txtOut);
                f << disasm::exportTextReport(insns, symbols, &cfg);
                std::cout << "Exported text report -> " << txtOut << "\n";
            }
            std::string jsonOut = argStr(args, "--export-json", "");
            if (!jsonOut.empty()) {
                std::ofstream f(jsonOut);
                if (!f) throw std::runtime_error("cannot write: " + jsonOut);
                f << disasm::exportJsonReport(insns, symbols, cfg);
                std::cout << "Exported JSON report -> " << jsonOut << "\n";
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
