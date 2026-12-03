#include "disasm/analysis.hpp"

#include <cassert>
#include <iostream>
#include <map>
#include <vector>

int main() {
    std::vector<disasm::Instruction> insns = {
        {0x1000, {0x31, 0xc0}, "xor", "eax, eax", disasm::FlowKind::Normal, false, 0},
        {0x1002, {0x74, 0x05}, "je", "0x1009", disasm::FlowKind::Normal, false, 0},
        {0x1004, {0xe8, 0x00, 0x00, 0x00, 0x00}, "call", "0x2000", disasm::FlowKind::Normal, false, 0},
        {0x1009, {0xc3}, "ret", "", disasm::FlowKind::Normal, false, 0},
    };
    for (auto& ins : insns) disasm::classifyInstruction(ins);
    assert(insns[1].flow == disasm::FlowKind::CondBranch && insns[1].hasTarget && insns[1].targetAddr == 0x1009);
    assert(insns[2].flow == disasm::FlowKind::Call && insns[2].targetAddr == 0x2000);
    assert(insns[3].flow == disasm::FlowKind::Return);

    auto cfg = disasm::buildCfg(insns);
    assert(cfg.blocks.size() == 3);
    assert(cfg.blocks[0].successors.size() == 2);  // branch to 0x1009 + fallthrough 0x1004
    assert(cfg.blocks[1].successors.size() == 1 && cfg.blocks[1].successors[0] == 0x1009);
    assert(cfg.blocks[2].successors.empty());

    std::map<uint64_t, std::string> syms = {{0x1000, "entry_fn"}, {0x2000, "helper_fn"}};
    auto txt = disasm::exportTextReport(insns, syms, &cfg);
    assert(txt.find("<entry_fn>:") != std::string::npos);
    assert(txt.find("<helper_fn>") != std::string::npos);
    auto js = disasm::exportJsonReport(insns, syms, cfg);
    assert(js.find("\"basic_blocks\"") != std::string::npos);

    std::cout << "disasm_tests: ALL PASSED\n";
    return 0;
}
