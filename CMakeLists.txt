cmake_minimum_required(VERSION 3.16)
project(disasm-view LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_library(disasm_analysis STATIC src/analysis.cpp)
target_include_directories(disasm_analysis PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(disasm_analysis PRIVATE -Wall -Wextra)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CAPSTONE REQUIRED capstone)

add_library(disasm_engine STATIC src/engine.cpp)
target_include_directories(disasm_engine PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include ${CAPSTONE_INCLUDE_DIRS})
target_compile_options(disasm_engine PRIVATE -Wall -Wextra)
target_link_libraries(disasm_engine PUBLIC disasm_analysis ${CAPSTONE_LIBRARIES})
target_link_directories(disasm_engine PUBLIC ${CAPSTONE_LIBRARY_DIRS})

add_executable(disasm-view src/main.cpp)
target_compile_options(disasm-view PRIVATE -Wall -Wextra)
target_link_libraries(disasm-view PRIVATE disasm_engine)

enable_testing()
add_executable(disasm_tests tests/test_disasm.cpp)
target_compile_options(disasm_tests PRIVATE -Wall -Wextra)
target_link_libraries(disasm_tests PRIVATE disasm_analysis)
add_test(NAME disasm_tests COMMAND disasm_tests)

option(BUILD_GUI "Build the Dear ImGui GUI frontend (disasm-view-gui)" OFF)
if(BUILD_GUI)
    include(FetchContent)
    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG v1.90.9
    )
    FetchContent_MakeAvailable(imgui)

    find_package(glfw3 REQUIRED)
    find_package(OpenGL REQUIRED)

    add_executable(disasm-view-gui
        src/gui_main.cpp
        ${imgui_SOURCE_DIR}/imgui.cpp
        ${imgui_SOURCE_DIR}/imgui_draw.cpp
        ${imgui_SOURCE_DIR}/imgui_tables.cpp
        ${imgui_SOURCE_DIR}/imgui_widgets.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    )
    target_include_directories(disasm-view-gui PRIVATE
        ${imgui_SOURCE_DIR}
        ${imgui_SOURCE_DIR}/backends
    )
    target_compile_options(disasm-view-gui PRIVATE -Wall -Wextra)
    target_link_libraries(disasm-view-gui PRIVATE disasm_engine glfw OpenGL::GL)
endif()
