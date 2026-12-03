#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace disasm {

enum class FlowKind {
    Normal,
    Jump,
    CondBranch,
    Call,
    Return
};

struct Instruction {
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    std::string mnemonic;
    std::string opStr;
    FlowKind flow = FlowKind::Normal;
    bool hasTarget = false;
    uint64_t targetAddr = 0;
};

struct BasicBlock {
    uint64_t startAddr = 0;
    uint64_t endAddr = 0;
    std::vector<Instruction> instructions;
    std::vector<uint64_t> successors;
};

struct ControlFlowGraph {
    std::vector<BasicBlock> blocks;
};

std::vector<uint8_t> readFile(const std::string& path);

// Built-in ELF64/ELF32 symbol table resolver (address -> symbol name)
std::map<uint64_t, std::string> resolveElfSymbols(const std::vector<uint8_t>& fileData);

// Classify instruction control-flow semantics & extract static hex target if present
void classifyInstruction(Instruction& insn);

// Construct basic blocks and branch edges from linear instructions
ControlFlowGraph buildCfg(const std::vector<Instruction>& insns);

// Exporters
std::string exportTextReport(const std::vector<Instruction>& insns,
                             const std::map<uint64_t, std::string>& symbols,
                             const ControlFlowGraph* cfg = nullptr);
std::string exportJsonReport(const std::vector<Instruction>& insns,
                             const std::map<uint64_t, std::string>& symbols,
                             const ControlFlowGraph& cfg);

}  // namespace disasm
