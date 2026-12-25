cmake_minimum_required(VERSION 3.21)
project(wirebridge_adapter LANGUAGES C)

find_package(PkgConfig REQUIRED)
pkg_check_modules(WIREBRIDGE REQUIRED IMPORTED_TARGET wirebridge>=1.0 wirebridge<2)
pkg_check_modules(WIRESHARK REQUIRED IMPORTED_TARGET wireshark)
find_package(Python3 3.14...<3.15 REQUIRED COMPONENTS Interpreter Development.Embed)
# STDARCH may be an empty virtualenv directory. Extensions belong to the base interpreter.
execute_process(COMMAND "${Python3_EXECUTABLE}" -I -c "import sysconfig; print(sysconfig.get_config_var('DESTSHARED'))"
                OUTPUT_VARIABLE DYNLOAD OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
get_filename_component(SDK_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_library(wb_config INTERFACE)
target_compile_options(wb_config INTERFACE -Wall -Wextra)
target_compile_definitions(wb_config INTERFACE
    WB_PY_SDK="${SDK_ROOT}" WB_PY_STDLIB="${Python3_STDLIB}"
    WB_PY_DYNLOAD="${DYNLOAD}" WB_PY_LIBRARY="$<TARGET_FILE:Python3::Python>")
target_link_options(wb_config INTERFACE -Wl,-z,defs -Wl,--no-as-needed)
target_link_libraries(wb_config INTERFACE Python3::Python PkgConfig::WIREBRIDGE PkgConfig::WIRESHARK ${CMAKE_DL_LIBS})
add_library(wirebridge_py MODULE plugin.c registry.c result.c)
set_target_properties(wirebridge_py PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
target_link_libraries(wirebridge_py PRIVATE wb_config)

if(BUILD_TESTING)
    add_executable(adapter_test ${CMAKE_SOURCE_DIR}/tests/adapter.c registry.c result.c)
    target_compile_options(adapter_test PRIVATE -UNDEBUG)
    target_link_libraries(adapter_test PRIVATE wb_config)
    add_test(NAME adapter COMMAND adapter_test)
    set_tests_properties(adapter PROPERTIES ENVIRONMENT
        "WIREBRIDGE_SCRIPTS=${CMAKE_SOURCE_DIR}/tests/integration/basic/probe.py;PYTHONMALLOC=debug")
endif()
