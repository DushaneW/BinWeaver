# Builds against an installed BinWeaver:
#   cmake --install build --prefix /opt/binweaver
#   cmake -S examples/find_package -B consumer -DCMAKE_PREFIX_PATH=/opt/binweaver
cmake_minimum_required(VERSION 3.20)
project(binweaver_consumer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(BinWeaver 0.7 REQUIRED)
add_executable(binweaver-summary main.cpp)
target_link_libraries(binweaver-summary PRIVATE BinWeaver::core)
