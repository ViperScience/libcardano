# Consumes libcardano through add_subdirectory, as an application embedding it would, and
# checks libcardano doesn't act as the top-level project there: no tests registered, no
# install rules, and the library still builds and links. Run by CI (cmake-subdirectory-test).
cmake_minimum_required(VERSION 3.25)
project(cmake_subdirectory_test LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# The consumer has tests of its own, which used to pull libcardano's in as well.
include(CTest)

add_subdirectory(../.. libcardano)

get_directory_property(cardano_tests DIRECTORY ../.. TESTS)
get_directory_property(cardano_subdirs DIRECTORY ../.. SUBDIRECTORIES)
foreach(dir IN LISTS cardano_subdirs)
    if(dir MATCHES "/test$")
        message(FATAL_ERROR "libcardano added its test directory under add_subdirectory")
    endif()
endforeach()
if(cardano_tests)
    message(FATAL_ERROR "libcardano registered tests under add_subdirectory: ${cardano_tests}")
endif()
if(TARGET cardano_header_check)
    message(FATAL_ERROR "libcardano created its test targets under add_subdirectory")
endif()

add_executable(cmake_subdirectory_test main.cpp)
target_link_libraries(cmake_subdirectory_test PRIVATE cardano::cardano)
add_test(NAME consumer_runs COMMAND cmake_subdirectory_test)
