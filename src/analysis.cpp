#include "disasm/analysis.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <stdexcept>

namespace disasm {

namespace {

template <typename T>
bool readInt(const std::vector<uint8_t>& d, size_t off, bool bigEndian, T& out) {
    if (off > d.size() || sizeof(T) > d.size() - off) return false;
    T v = 0;
    if (bigEndian) {
        for (size_t i = 0; i < sizeof(T); ++i) v = static_cast<T>((v << 8) | d[off + i]);
    } else {
        for (size_t i = 0; i < sizeof(T); ++i) v |= static_cast<T>(d[off + i]) << (8 * i);
    }
    out = v;
    return true;
}

std::string readCString(const std::vector<uint8_t>& d, size_t off) {
    if (off >= d.size()) return "";
    std::string s;
    for (size_t i = off; i < d.size() && d[i] != 0 && s.size() < 256; ++i) s += static_cast<char>(d[i]);
    return s;
}

std::string escapeJson(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        if (c == '"') oss << "\\\"";
        else if (c == '\\') oss << "\\\\";
        else if (c == '\n') oss << "\\n";
        else oss << static_cast<char>(c);
    }
    return oss.str();
}

bool tryParseHexTarget(const std::string& opStr, uint64_t& targetOut) {
    auto pos = opStr.find("0x");
    if (pos == std::string::npos) pos = opStr.find("0X");
    if (pos == std::string::npos) return false;
    // Skip memory operands like [rip + 0x...]
    if (opStr.find('[') != std::string::npos) return false;
    try {
        size_t consumed = 0;
        uint64_t val = std::stoull(opStr.substr(pos), &consumed, 16);
        if (consumed > 2) {
            targetOut = val;
            return true;
        }
    } catch (...) {}
    return false;
}

}  // namespace

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

std::map<uint64_t, std::string> resolveElfSymbols(const std::vector<uint8_t>& d) {
    std::map<uint64_t, std::string> symbols;
    if (d.size() < 64 || d[0] != 0x7F || d[1] != 'E' || d[2] != 'L' || d[3] != 'F') return symbols;
    bool is64 = (d[4] == 2);
    bool be = (d[5] == 2);

    uint64_t shoff = 0;
    uint16_t shentsize = 0, shnum = 0;
    if (is64) {
        readInt(d, 40, be, shoff);
        readInt(d, 58, be, shentsize);
        readInt(d, 60, be, shnum);
    } else {
        uint32_t s32 = 0;
        readInt(d, 32, be, s32);
        shoff = s32;
        readInt(d, 46, be, shentsize);
        readInt(d, 48, be, shnum);
    }
    size_t minSh = is64 ? 64 : 40;
    if (shnum == 0 || shentsize < minSh || shoff > d.size() ||
        static_cast<uint64_t>(shnum) * shentsize > d.size() - shoff) {
        return symbols;
    }

    struct RawSec { uint32_t type = 0, link = 0; uint64_t off = 0, sz = 0, ent = 0; };
    std::vector<RawSec> secs(shnum);
    for (uint16_t i = 0; i < shnum; ++i) {
        size_t b = static_cast<size_t>(shoff + static_cast<uint64_t>(i) * shentsize);
        readInt(d, b + 4, be, secs[i].type);
        if (is64) {
            readInt(d, b + 24, be, secs[i].off);
            readInt(d, b + 32, be, secs[i].sz);
            readInt(d, b + 40, be, secs[i].link);
            readInt(d, b + 56, be, secs[i].ent);
        } else {
            uint32_t o32 = 0, sz32 = 0, e32 = 0;
            readInt(d, b + 16, be, o32);
            readInt(d, b + 20, be, sz32);
            readInt(d, b + 24, be, secs[i].link);
            readInt(d, b + 36, be, e32);
            secs[i].off = o32; secs[i].sz = sz32; secs[i].ent = e32;
        }
    }

    for (const auto& s : secs) {
        if ((s.type != 2 && s.type != 11) || s.ent == 0 || s.link >= secs.size()) continue;
        const auto& str = secs[s.link];
        if (s.off > d.size() || s.sz > d.size() - s.off) continue;
        if (str.off > d.size() || str.sz > d.size() - str.off) continue;
        size_t minSym = is64 ? 24 : 16;
        if (s.ent < minSym) continue;
        size_t count = static_cast<size_t>(s.sz / s.ent);
        for (size_t i = 0; i < count; ++i) {
            size_t b = static_cast<size_t>(s.off + i * s.ent);
            uint32_t nameOff = 0;
            uint64_t addr = 0;
            readInt(d, b, be, nameOff);
            if (is64) {
                readInt(d, b + 8, be, addr);
            } else {
                uint32_t v32 = 0;
                readInt(d, b + 4, be, v32);
                addr = v32;
            }
            if (addr != 0 && nameOff > 0 && nameOff < str.sz) {
                std::string name = readCString(d, static_cast<size_t>(str.off + nameOff));
                if (!name.empty()) symbols[addr] = std::move(name);
            }
        }
    }
    return symbols;
}

void classifyInstruction(Instruction& insn) {
    const std::string& m = insn.mnemonic;
    insn.flow = FlowKind::Normal;
    insn.hasTarget = false;
    insn.targetAddr = 0;

    if (m == "ret" || m == "retn" || m == "retq" || m == "bx" || m == "hlt" || m == "ud2") {
        insn.flow = FlowKind::Return;
    } else if (m == "call" || m == "callq" || m == "bl" || m == "blr") {
        insn.flow = FlowKind::Call;
        insn.hasTarget = tryParseHexTarget(insn.opStr, insn.targetAddr);
    } else if (m == "jmp" || m == "jmpq" || m == "b") {
        insn.flow = FlowKind::Jump;
        insn.hasTarget = tryParseHexTarget(insn.opStr, insn.targetAddr);
    } else if ((!m.empty() && m[0] == 'j') || m.rfind("b.", 0) == 0 || m == "cbz" || m == "cbnz" ||
               m == "tbz" || m == "tbnz" || m == "beq" || m == "bne" || m == "blt" || m == "bgt") {
        insn.flow = FlowKind::CondBranch;
        insn.hasTarget = tryParseHexTarget(insn.opStr, insn.targetAddr);
    }
}

ControlFlowGraph buildCfg(const std::vector<Instruction>& insns) {
    ControlFlowGraph cfg;
    if (insns.empty()) return cfg;

    std::set<uint64_t> leaders;
    std::set<uint64_t> validAddrs;
    for (const auto& ins : insns) validAddrs.insert(ins.address);

    leaders.insert(insns.front().address);
    for (size_t i = 0; i < insns.size(); ++i) {
        const auto& ins = insns[i];
        if (ins.flow == FlowKind::Jump || ins.flow == FlowKind::CondBranch || ins.flow == FlowKind::Return) {
            if (ins.hasTarget && validAddrs.count(ins.targetAddr)) leaders.insert(ins.targetAddr);
            if (i + 1 < insns.size()) leaders.insert(insns[i + 1].address);
        }
    }

    BasicBlock cur;
    for (size_t i = 0; i < insns.size(); ++i) {
        const auto& ins = insns[i];
        if (!cur.instructions.empty() && leaders.count(ins.address)) {
            cfg.blocks.push_back(std::move(cur));
            cur = BasicBlock{};
        }
        if (cur.instructions.empty()) cur.startAddr = ins.address;
        cur.endAddr = ins.address + ins.bytes.size();
        cur.instructions.push_back(ins);
    }
    if (!cur.instructions.empty()) cfg.blocks.push_back(std::move(cur));

    for (size_t i = 0; i < cfg.blocks.size(); ++i) {
        auto& blk = cfg.blocks[i];
        const auto& last = blk.instructions.back();
        if (last.flow == FlowKind::Return) {
            // no fallthrough
        } else if (last.flow == FlowKind::Jump) {
            if (last.hasTarget) blk.successors.push_back(last.targetAddr);
        } else if (last.flow == FlowKind::CondBranch) {
            if (last.hasTarget) blk.successors.push_back(last.targetAddr);
            if (i + 1 < cfg.blocks.size()) blk.successors.push_back(cfg.blocks[i + 1].startAddr);
        } else {
            if (i + 1 < cfg.blocks.size()) blk.successors.push_back(cfg.blocks[i + 1].startAddr);
        }
    }
    return cfg;
}

std::string exportTextReport(const std::vector<Instruction>& insns,
                             const std::map<uint64_t, std::string>& symbols,
                             const ControlFlowGraph* cfg) {
    std::ostringstream oss;
    for (const auto& ins : insns) {
        auto symIt = symbols.find(ins.address);
        if (symIt != symbols.end()) {
            oss << "\n<" << symIt->second << ">:\n";
        }
        oss << "0x" << std::right << std::hex << std::setw(8) << std::setfill('0') << ins.address
            << std::dec << std::setfill(' ') << "  ";
        for (uint8_t b : ins.bytes) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b) << ' ';
        }
        oss << std::dec << std::setfill(' ');
        size_t padCount = ins.bytes.size() < 10 ? (10 - ins.bytes.size()) : 1;
        for (size_t p = 0; p < padCount; ++p) oss << "   ";
        oss << std::left << std::setw(9) << ins.mnemonic << " " << ins.opStr;
        if (ins.hasTarget) {
            auto tIt = symbols.find(ins.targetAddr);
            if (tIt != symbols.end()) oss << "   ; <" << tIt->second << ">";
        }
        oss << "\n";
    }
    if (cfg && !cfg->blocks.empty()) {
        oss << "\n--- Control-Flow Graph (" << cfg->blocks.size() << " basic block(s)) ---\n";
        for (size_t i = 0; i < cfg->blocks.size(); ++i) {
            const auto& b = cfg->blocks[i];
            oss << "BB" << i << " [0x" << std::hex << b.startAddr << " .. 0x" << b.endAddr << std::dec
                << "] (" << b.instructions.size() << " insns) ->";
            if (b.successors.empty()) oss << " (exit)";
            for (uint64_t succ : b.successors) oss << " 0x" << std::hex << succ << std::dec;
            oss << "\n";
        }
    }
    return oss.str();
}

std::string exportJsonReport(const std::vector<Instruction>& insns,
                             const std::map<uint64_t, std::string>& symbols,
                             const ControlFlowGraph& cfg) {
    std::ostringstream oss;
    oss << "{\n  \"instructions\": [\n";
    for (size_t i = 0; i < insns.size(); ++i) {
        const auto& ins = insns[i];
        oss << "    {\"address\":\"0x" << std::hex << ins.address << std::dec
            << "\",\"mnemonic\":\"" << escapeJson(ins.mnemonic)
            << "\",\"operands\":\"" << escapeJson(ins.opStr) << "\"";
        auto sit = symbols.find(ins.address);
        if (sit != symbols.end()) oss << ",\"symbol\":\"" << escapeJson(sit->second) << "\"";
        if (ins.hasTarget) oss << ",\"target\":\"0x" << std::hex << ins.targetAddr << std::dec << "\"";
        oss << "}" << (i + 1 < insns.size() ? "," : "") << "\n";
    }
    oss << "  ],\n  \"basic_blocks\": [\n";
    for (size_t i = 0; i < cfg.blocks.size(); ++i) {
        const auto& b = cfg.blocks[i];
        oss << "    {\"start\":\"0x" << std::hex << b.startAddr << "\",\"end\":\"0x" << b.endAddr
            << std::dec << "\",\"count\":" << b.instructions.size() << ",\"successors\":[";
        for (size_t j = 0; j < b.successors.size(); ++j) {
            if (j) oss << ",";
            oss << "\"0x" << std::hex << b.successors[j] << std::dec << "\"";
        }
        oss << "]}" << (i + 1 < cfg.blocks.size() ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

}  // namespace disasm
