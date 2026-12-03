#include "disasm/engine.hpp"

#include <algorithm>
#include <capstone/capstone.h>
#include <stdexcept>

namespace disasm {

namespace {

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

}  // namespace

std::vector<Instruction> disassembleBuffer(const std::vector<uint8_t>& data,
                                           size_t offset,
                                           size_t length,
                                           uint64_t baseAddr,
                                           const std::string& archName) {
    if (offset >= data.size()) throw std::runtime_error("--offset is past end of file");
    size_t maxLen = data.size() - offset;
    size_t actualLen = std::min(length, maxLen);

    csh handle = 0;
    if (cs_open(archFromName(archName), modeFromName(archName), &handle) != CS_ERR_OK) {
        throw std::runtime_error("capstone: failed to initialize engine");
    }

    cs_insn* insn = nullptr;
    size_t count = cs_disasm(handle, data.data() + offset, actualLen, baseAddr, 0, &insn);
    std::vector<Instruction> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        Instruction item;
        item.address = insn[i].address;
        item.bytes.assign(insn[i].bytes, insn[i].bytes + insn[i].size);
        item.mnemonic = insn[i].mnemonic;
        item.opStr = insn[i].op_str;
        classifyInstruction(item);
        out.push_back(std::move(item));
    }
    if (count > 0) cs_free(insn, count);
    cs_close(&handle);
    return out;
}

}  // namespace disasm
