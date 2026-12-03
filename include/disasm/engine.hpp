#pragma once

#include "disasm/analysis.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace disasm {

std::vector<Instruction> disassembleBuffer(const std::vector<uint8_t>& data,
                                           size_t offset,
                                           size_t length,
                                           uint64_t baseAddr,
                                           const std::string& archName);

}  // namespace disasm
