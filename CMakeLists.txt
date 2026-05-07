cmake_minimum_required(VERSION 3.19)
project(network1 LANGUAGES CXX)

#find_package(Qt6 6.5 REQUIRED COMPONENTS Core Widgets)
#find_package(Qt6 6.5 REQUIRED COMPONENTS Core Widgets Graphs)
#find_package(Qt6 COMPONENTS Core Widgets Charts REQUIRED)
find_package(Qt6 6.9 COMPONENTS Core Widgets Charts REQUIRED Concurrent)

qt_standard_project_setup()

set(NPCAP_ROOT "C:/Program Files/Npcap SDK")
include_directories("${NPCAP_ROOT}/Include")
link_directories("${NPCAP_ROOT}/Lib/x64")

# Npcap 库（与 VS 设置相同）
set(NPCAP_LIBS
    Packet.lib
    wpcap.lib
    Ws2_32.lib
)

include_directories(
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/protocolhead"
    "${CMAKE_CURRENT_SOURCE_DIR}/protocolscore"
)

file(GLOB PROTOCOL_HEAD_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/protocolhead/*.h"
)

file(GLOB PROTOCOL_CORE_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/protocolscore/*.cpp"
)

qt_add_executable(network1
    WIN32 MACOSX_BUNDLE
    main.cpp
    mainwindow.h
    mainwindow.cpp
    ${PROTOCOL_HEAD_SOURCES}
    ${PROTOCOL_CORE_SOURCES}
    capture.cpp
    capture.h
    interface.h
    interface.cpp
    packet.h
    packet_pool.h
    parser.cpp
    parser.h
    protocol_parser.h
    protocol_registry.cpp
    protocol_registry.h
    threadsafe_queue.h
    pcap_loader.cpp
    pcap_loader.h
    statswindow.cpp
    statswindow.h
    pcap_indexer.cpp
    pcap_indexer.h


    fast_summary_parser.cpp
    fast_summary_parser.h
    full_packet_parser.cpp
    full_packet_parser.h
    parse_main_thread.h
)

target_link_libraries(network1
    PRIVATE
        Qt::Core
        Qt::Widgets
        ${NPCAP_LIBS}
        Qt6::Charts
        Qt6::Concurrent
)

include(GNUInstallDirs)

install(TARGETS network1
    BUNDLE  DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

qt_generate_deploy_app_script(
    TARGET network1
    OUTPUT_SCRIPT deploy_script
    NO_UNSUPPORTED_PLATFORM_ERROR
)
install(SCRIPT ${deploy_script})
