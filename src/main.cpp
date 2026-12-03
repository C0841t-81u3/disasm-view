// disasm-view — CLI disassembler built on Capstone
// GUI frontend (Dear ImGui, with a control-flow graph view) is wired up in
// CMakeLists.txt behind -DBUILD_GUI=ON but not yet implemented — this binary
// is the working CLI core.

#include <algorithm>
#include <capstone/capstone.h>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

cs_arch archFromName(const std::string& name) {
    if (name == "x86" || name == "x64") return CS_ARCH_X86;
    if (name == "arm") return CS_ARCH_ARM;
    if (name == "arm64") return CS_ARCH_ARM64;
    throw std::runtime_error("unsupported --arch: " + name + " (use x86, x64, arm, arm64)");
}

cs_mode modeFromName(const std::string& name) {
    if (name == "x64" || name == "arm64") return CS_MODE_64;
    if (name == "x86") return CS_MODE_32;
    if (name == "arm") return CS_MODE_ARM;
    return CS_MODE_32;
}

size_t argNum(const std::vector<std::string>& args, const std::string& flag, size_t def) {
    auto it = std::find(args.begin(), args.end(), flag);
    if (it != args.end() && (it + 1) != args.end()) return std::stoul(*(it + 1), nullptr, 0);
    return def;
}

std::string argStr(const std::vector<std::string>& args, const std::string& flag,
                    const std::string& def) {
    auto it = std::find(args.begin(), args.end(), flag);
    if (it != args.end() && (it + 1) != args.end()) return *(it + 1);
    return def;
}

void printUsage() {
    std::cout << "disasm-view — Capstone-powered disassembler\n\n"
                  "Usage:\n"
                  "  disasm-view <file> [--offset N] [--length N] [--arch x86|x64|arm|arm64] "
                  "[--base 0xADDR]\n\n"
                  "Examples:\n"
                  "  disasm-view ./a.out --offset 0x1000 --length 64 --arch x64\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) {
        printUsage();
        return 1;
    }

    try {
        std::string file = args[0];
        auto data = readFile(file);

        size_t offset = argNum(args, "--offset", 0);
        size_t length = argNum(args, "--length", data.size() - offset);
        uint64_t base = argNum(args, "--base", 0);
        std::string archName = argStr(args, "--arch", "x64");

        if (offset >= data.size()) throw std::runtime_error("--offset is past end of file");
        length = std::min(length, data.size() - offset);

        csh handle;
        cs_arch arch = archFromName(archName);
        cs_mode mode = modeFromName(archName);
        if (cs_open(arch, mode, &handle) != CS_ERR_OK)
            throw std::runtime_error("capstone: failed to initialize engine");

        cs_insn* insn;
        size_t count = cs_disasm(handle, data.data() + offset, length, base, 0, &insn);
        if (count == 0) {
            std::cout << "(no instructions decoded — check --arch/--offset)\n";
        } else {
            for (size_t i = 0; i < count; ++i) {
                std::cout << std::right << "0x" << std::hex << std::setw(8) << std::setfill('0')
                           << insn[i].address << std::dec << std::setfill(' ') << "  ";
                for (int b = 0; b < insn[i].size; ++b)
                    std::cout << std::hex << std::setw(2) << std::setfill('0')
                               << (int)insn[i].bytes[b] << ' ';
                std::cout << std::dec << std::setfill(' ');
                for (int pad = insn[i].size; pad < 8; ++pad) std::cout << "   ";
                std::cout << std::left << std::setw(8) << insn[i].mnemonic << " "
                           << insn[i].op_str << "\n";
            }
            std::cout << "\n" << count << " instruction(s) decoded\n";
            cs_free(insn, count);
        }
        cs_close(&handle);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
