// disasm-view-gui — Dear ImGui linear disassembler & 2D Control-Flow Graph viewer

#include "disasm/engine.hpp"

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

struct AppState {
    char pathBuf[512] = "";
    char offsetBuf[32] = "0x0";
    char lengthBuf[32] = "256";
    char baseBuf[32] = "0x1000";
    int archIdx = 1;  // x64
    std::vector<disasm::Instruction> insns;
    std::map<uint64_t, std::string> symbols;
    disasm::ControlFlowGraph cfg;
    std::string status = "Enter a binary path and click Disassemble.";
};

const char* kArches[] = {"x86", "x64", "arm", "arm64"};

void runDisasm(AppState& st) {
    try {
        auto data = disasm::readFile(st.pathBuf);
        size_t off = std::stoull(st.offsetBuf, nullptr, 0);
        size_t len = std::stoull(st.lengthBuf, nullptr, 0);
        uint64_t base = std::stoull(st.baseBuf, nullptr, 0);
        st.symbols = disasm::resolveElfSymbols(data);
        st.insns = disasm::disassembleBuffer(data, off, len, base, kArches[st.archIdx]);
        st.cfg = disasm::buildCfg(st.insns);
        st.status = "Decoded " + std::to_string(st.insns.size()) + " instruction(s), " +
                    std::to_string(st.cfg.blocks.size()) + " basic block(s).";
    } catch (const std::exception& e) {
        st.status = std::string("Error: ") + e.what();
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (!glfwInit()) return 1;
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);

    GLFWwindow* window = glfwCreateWindow(1360, 840, "disasm-view — Disassembler & CFG", nullptr, nullptr);
    if (!window) { glfwTerminate(); return 1; }
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::StyleColorsDark();
    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init("#version 330");

    AppState st;
    if (argc > 1) {
        std::strncpy(st.pathBuf, argv[1], sizeof(st.pathBuf) - 1);
        runDisasm(st);
    }

    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
        ImGui::Begin("disasm-view", nullptr,
                     ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                         ImGuiWindowFlags_NoTitleBar);

        ImGui::InputText("Binary", st.pathBuf, sizeof(st.pathBuf));
        ImGui::SetNextItemWidth(100); ImGui::InputText("Offset", st.offsetBuf, sizeof(st.offsetBuf)); ImGui::SameLine();
        ImGui::SetNextItemWidth(100); ImGui::InputText("Length", st.lengthBuf, sizeof(st.lengthBuf)); ImGui::SameLine();
        ImGui::SetNextItemWidth(110); ImGui::InputText("Base", st.baseBuf, sizeof(st.baseBuf)); ImGui::SameLine();
        ImGui::SetNextItemWidth(90); ImGui::Combo("Arch", &st.archIdx, kArches, 4); ImGui::SameLine();
        if (ImGui::Button("Disassemble")) runDisasm(st);
        ImGui::SameLine();
        if (ImGui::Button("Export JSON") && !st.insns.empty()) {
            std::ofstream f("disasm_report.json");
            f << disasm::exportJsonReport(st.insns, st.symbols, st.cfg);
            st.status = "Exported disasm_report.json";
        }
        ImGui::Text("%s", st.status.c_str());
        ImGui::Separator();

        if (ImGui::BeginTabBar("DisasmTabs")) {
            if (ImGui::BeginTabItem("Linear View")) {
                if (ImGui::BeginTable("InsnTbl", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
                    ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120);
                    ImGui::TableSetupColumn("Mnemonic", ImGuiTableColumnFlags_WidthFixed, 100);
                    ImGui::TableSetupColumn("Operands");
                    ImGui::TableSetupColumn("Symbol / Target");
                    ImGui::TableHeadersRow();
                    for (const auto& ins : st.insns) {
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn(); ImGui::Text("0x%08llx", static_cast<unsigned long long>(ins.address));
                        ImGui::TableNextColumn();
                        ImVec4 col = ImVec4(0.9f, 0.9f, 0.9f, 1.0f);
                        if (ins.flow == disasm::FlowKind::Jump || ins.flow == disasm::FlowKind::CondBranch) col = ImVec4(1.0f, 0.75f, 0.25f, 1.0f);
                        else if (ins.flow == disasm::FlowKind::Call) col = ImVec4(0.35f, 0.85f, 1.0f, 1.0f);
                        else if (ins.flow == disasm::FlowKind::Return) col = ImVec4(1.0f, 0.45f, 0.45f, 1.0f);
                        ImGui::TextColored(col, "%s", ins.mnemonic.c_str());
                        ImGui::TableNextColumn(); ImGui::TextUnformatted(ins.opStr.c_str());
                        ImGui::TableNextColumn();
                        auto sit = st.symbols.find(ins.address);
                        if (sit != st.symbols.end()) ImGui::TextColored(ImVec4(0.5f, 1, 0.5f, 1), "<%s>", sit->second.c_str());
                        else if (ins.hasTarget) ImGui::Text("-> 0x%llx", static_cast<unsigned long long>(ins.targetAddr));
                    }
                    ImGui::EndTable();
                }
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("Control-Flow Graph")) {
                ImGui::BeginChild("CfgCanvas", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
                ImDrawList* dl = ImGui::GetWindowDrawList();
                ImVec2 origin = ImGui::GetCursorScreenPos();
                std::map<uint64_t, ImVec2> blockTop, blockBottom;

                float x = 24.0f, y = 24.0f;
                for (size_t i = 0; i < st.cfg.blocks.size(); ++i) {
                    const auto& b = st.cfg.blocks[i];
                    float bw = 320.0f;
                    float bh = 28.0f + static_cast<float>(b.instructions.size()) * 18.0f;
                    ImVec2 p0(origin.x + x, origin.y + y);
                    ImVec2 p1(p0.x + bw, p0.y + bh);
                    blockTop[b.startAddr] = ImVec2(p0.x + bw * 0.5f, p0.y);
                    blockBottom[b.startAddr] = ImVec2(p0.x + bw * 0.5f, p1.y);

                    dl->AddRectFilled(p0, p1, IM_COL32(30, 34, 44, 255), 6.0f);
                    dl->AddRect(p0, p1, IM_COL32(90, 140, 220, 255), 6.0f, 0, 1.5f);
                    char hdr[64];
                    std::snprintf(hdr, sizeof(hdr), "BB%zu  0x%llx", i, static_cast<unsigned long long>(b.startAddr));
                    dl->AddText(ImVec2(p0.x + 8, p0.y + 6), IM_COL32(130, 210, 255, 255), hdr);

                    float ty = p0.y + 24.0f;
                    for (const auto& ins : b.instructions) {
                        std::string line = ins.mnemonic + " " + ins.opStr;
                        dl->AddText(ImVec2(p0.x + 10, ty), IM_COL32(230, 230, 230, 255), line.c_str());
                        ty += 18.0f;
                    }
                    y += bh + 36.0f;
                    if (y > 620.0f) { y = 24.0f; x += bw + 60.0f; }
                }

                for (const auto& b : st.cfg.blocks) {
                    auto src = blockBottom[b.startAddr];
                    for (size_t e = 0; e < b.successors.size(); ++e) {
                        auto it = blockTop.find(b.successors[e]);
                        if (it == blockTop.end()) continue;
                        ImU32 col = (e == 0) ? IM_COL32(80, 220, 120, 220) : IM_COL32(240, 100, 100, 220);
                        dl->AddBezierCubic(src, ImVec2(src.x, src.y + 25), ImVec2(it->second.x, it->second.y - 25),
                                           it->second, col, 2.0f);
                    }
                }
                ImGui::Dummy(ImVec2(x + 360.0f, 700.0f));
                ImGui::EndChild();
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }

        ImGui::End();
        ImGui::Render();
        int w, h;
        glfwGetFramebufferSize(window, &w, &h);
        glViewport(0, 0, w, h);
        glClearColor(0.09f, 0.10f, 0.12f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(window);
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}
