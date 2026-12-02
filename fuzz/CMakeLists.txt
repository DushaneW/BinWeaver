if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR MINGW OR MSVC)
  message(FATAL_ERROR "BINWEAVER_FUZZ requires Clang with libFuzzer on Linux or macOS (MinGW and MSVC targets are unsupported). Use binweaver-replay elsewhere.")
endif()

foreach(target binweaver-fuzz binweaver-fuzz-rules)
  add_executable(${target})
  target_link_libraries(${target} PRIVATE binweaver_core)
  target_compile_options(${target} PRIVATE -fsanitize=fuzzer)
  target_link_options(${target} PRIVATE -fsanitize=fuzzer)
endforeach()
target_sources(binweaver-fuzz PRIVATE fuzz_analyze.cpp)
target_sources(binweaver-fuzz-rules PRIVATE fuzz_rules.cpp)
# The core library needs coverage instrumentation too, otherwise libFuzzer
# only sees the harness.
target_compile_options(binweaver_core PRIVATE -fsanitize=fuzzer-no-link)
