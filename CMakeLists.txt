cmake_minimum_required(VERSION 3.16)
project(airgate-android LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Size & memory optimization flags for mobile daemon
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE MinSizeRel)
endif()

add_compile_options(
  -Wall
  -Wextra
  -Wno-unused-parameter
  -fno-exceptions
  -fno-rtti
  -ffunction-sections
  -fdata-sections
)

if(APPLE)
  add_link_options(-Wl,-dead_strip)
else()
  add_link_options(-Wl,--gc-sections)
endif()

set(COMMON_SOURCES
  src/common/log.cpp
  src/common/config.cpp
  src/common/ipv4_classifier.cpp
)

set(DAEMON_SOURCES
  src/daemon/event_loop.cpp
  src/daemon/rpc_server.cpp
  src/daemon/topology_builder.cpp
  src/daemon/gateway_controller.cpp
  src/daemon/linux_netlink.cpp
  src/daemon/linux_firewall.cpp
  src/daemon/linux_routing.cpp
  src/daemon/linux_qos.cpp
  src/daemon/linux_tuning.cpp
  src/daemon/linux_diagnostics.cpp
  src/daemon/linux_power_guard.cpp
  src/daemon/linux_capture.cpp
  src/daemon/linux_lan_services.cpp
  src/daemon/linux_radio.cpp
)

add_library(airgate_common STATIC ${COMMON_SOURCES})
target_include_directories(airgate_common PUBLIC src)

add_library(airgate_core STATIC ${DAEMON_SOURCES})
target_include_directories(airgate_core PUBLIC src)
target_link_libraries(airgate_core PUBLIC airgate_common)

add_executable(airgated src/daemon/main.cpp)
target_link_libraries(airgated PRIVATE airgate_core)

add_executable(airgatectl src/cli/airgatectl.cpp)
target_link_libraries(airgatectl PRIVATE airgate_common)

enable_testing()
add_executable(test_core tests/test_core.cpp)
target_link_libraries(test_core PRIVATE airgate_core)
add_test(NAME airgate_core_tests COMMAND test_core)
