cmake_minimum_required(VERSION 3.10)
project(dpi_project CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_library(PCAP_LIB pcap REQUIRED)
find_package(Threads REQUIRED)

# Live capture tool
add_executable(dpi
    src/main.cpp
    src/inspector.cpp
    src/signature_engine.cpp
)
target_link_libraries(dpi ${PCAP_LIB} Threads::Threads)

# Benchmark (single vs multithreaded)
add_executable(benchmark
    src/benchmark.cpp
    src/inspector.cpp
    src/signature_engine.cpp
)
target_link_libraries(benchmark ${PCAP_LIB} Threads::Threads)