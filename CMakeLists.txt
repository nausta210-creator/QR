cmake_minimum_required(VERSION 3.16)

project(StegoShieldLSB VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CORE_SRCS
    src/record.cpp
    src/auth.cpp
    src/storage.cpp
    src/stego.cpp
    src/analysis.cpp
)

# Основное графическое приложение.
# Автоматический выбор Qt6 или Qt5.

find_package(Qt6 COMPONENTS Widgets QUIET)

if(Qt6_FOUND)

    message(STATUS "Найдена Qt6 Widgets")

    add_executable(stegoshield_gui
        ${CORE_SRCS}
        src/gui.cpp
        src/main.cpp
    )

    target_link_libraries(stegoshield_gui
        PRIVATE Qt6::Widgets
    )

elseif(NOT Qt6_FOUND)

    find_package(Qt5 COMPONENTS Widgets QUIET)

    if(Qt5_FOUND)

        message(STATUS "Найдена Qt5 Widgets")

        add_executable(stegoshield_gui
            ${CORE_SRCS}
            src/gui.cpp
            src/main.cpp
        )

        target_link_libraries(stegoshield_gui
            PRIVATE Qt5::Widgets
        )

    else()

        message(WARNING
            "Qt5/Qt6 Widgets не найдена. "
            "Графическое приложение не будет собрано. "
            "Установите Qt5 или Qt6 Widgets."
        )

    endif()

endif()

# Отдельная программа автоматического тестирования.

add_executable(stegoshield_tests
    ${CORE_SRCS}
    tests/test_runner.cpp
)

# Отключение расширений компилятора.
set_target_properties(stegoshield_tests PROPERTIES
    CXX_EXTENSIONS OFF
)

if(TARGET stegoshield_gui)
    set_target_properties(stegoshield_gui PROPERTIES
        CXX_EXTENSIONS OFF
    )
endif()

if(TARGET stegoshield_tests AND TARGET stegoshield_gui)
  add_custom_command(TARGET stegoshield_gui POST_BUILD
    COMMAND $<TARGET_FILE:stegoshield_tests>
    COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/data"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/data/test_sandbox/records.bin"
            "${CMAKE_BINARY_DIR}/data/records.bin"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/data/test_sandbox/cover_256.png"
            "${CMAKE_BINARY_DIR}/data/cover_256.png"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/data/test_sandbox/stego_lsbr.png"
            "${CMAKE_BINARY_DIR}/data/stego_lsbr.png"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_SOURCE_DIR}/data/test_sandbox/stego_lsbm.bmp"
            "${CMAKE_BINARY_DIR}/data/stego_lsbm.bmp"
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Running tests and copying test_sandbox data to build/data..."
  )
endif()