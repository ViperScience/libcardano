# MIT License
#
# Copyright (c) 2022 Viper Staking
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Use Catch2 as the unit testing framework. Prefer a vcpkg/system package
# (vcpkg port: catch2) and fall back to FetchContent when it is not found.
if(NOT CARDANO_PREFER_FETCHCONTENT)
    find_package(Catch2 3 CONFIG QUIET)
endif()
if(Catch2_FOUND)
    message(STATUS "libcardano: Catch2 found via find_package (${Catch2_DIR})")
else()
    message(STATUS "libcardano: Catch2 provided by FetchContent")
    FetchContent_Declare(
        Catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG        v3.6.0
    )
    FetchContent_MakeAvailable(Catch2)
endif()

# Need the boost multiprecision library (header only). It is header-only, so we
# don't request it as a find_package COMPONENT: some Boost packages (e.g. Debian
# Boost 1.74) don't ship a per-library CMake config for header-only libraries,
# which makes `COMPONENTS multiprecision` fail. Finding the umbrella package and
# aliasing the header target is sufficient.
if(NOT CARDANO_PREFER_FETCHCONTENT)
    # CONFIG: the FindBoost module is deprecated (policy CMP0167, CMake >= 3.30).
    find_package(Boost CONFIG QUIET)
endif()
if(Boost_FOUND)
    message(STATUS "libcardano: Boost found via find_package (${Boost_DIR})")
    if(NOT TARGET Boost::multiprecision)
        add_library(Boost::multiprecision ALIAS Boost::headers)
    endif()
else()
    message(STATUS "libcardano: Boost provided by FetchContent")
    FetchContent_Declare(
        Boost
        URL https://github.com/boostorg/boost/releases/download/boost-1.84.0/boost-1.84.0.tar.xz
        URL_MD5 893b5203b862eb9bbd08553e24ff146a
        DOWNLOAD_EXTRACT_TIMESTAMP ON
        EXCLUDE_FROM_ALL
    )
    set(BOOST_INCLUDE_LIBRARIES multiprecision)
    FetchContent_MakeAvailable(Boost)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

set(TEST_LIBCARDANO_LIBS
    Catch2::Catch2WithMain
    OpenSSL::SSL
    Threads::Threads
    Botan::Botan
    cppbor::cppbor
    ${CARDANO_SODIUM_TARGET}
    cardano::cardano
)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

################################################################################
# Test the encoding APIs
################################################################################
ADD_EXECUTABLE(test_cardano_encodings  test_cardano_encoding_apis.cpp)
target_link_libraries(test_cardano_encodings PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Encoding APIs" test_cardano_encodings)

################################################################################
# Test the Cardano Ed25519 API (libsodium wrapper)
################################################################################
ADD_EXECUTABLE(test_cardano_ed25519_api test_cardano_ed25519_api.cpp)
target_link_libraries(test_cardano_ed25519_api PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Ed25519 API" test_cardano_ed25519_api)

################################################################################
# Test the Cardano BIP32-Ed25519 API
################################################################################
ADD_EXECUTABLE(test_cardano_bip32_ed25519_api
    test_cardano_bip32_ed25519_api.cpp
)
target_link_libraries(test_cardano_bip32_ed25519_api PRIVATE
    ${TEST_LIBCARDANO_LIBS}
)
ADD_TEST("Cardano BIP32-Ed25519 API" test_cardano_bip32_ed25519_api)

################################################################################
# Test the Cardano Address API
################################################################################
ADD_EXECUTABLE(test_cardano_address test_cardano_address_api.cpp)
target_link_libraries(test_cardano_address PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Address API" test_cardano_address)

################################################################################
# Test the Cardano Mnemonic API
################################################################################
ADD_EXECUTABLE(test_cardano_mnemonic test_cardano_mnemonic_api.cpp)
target_link_libraries(test_cardano_mnemonic PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Mnemonic API" test_cardano_mnemonic)

################################################################################
# Test Cardano ledger types and CBOR serialization.
################################################################################

################################################################################
# Test Shelley-Era transaction building, signing, and serializing to CBOR.
################################################################################
ADD_EXECUTABLE(test_shelley_tx test_cardano_shelley_transaction_api.cpp)
target_link_libraries(test_shelley_tx PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Transaction API [Shelley-Era]" test_shelley_tx)

################################################################################
# Test Cardano transaction building, signing, and serializing to CBOR
################################################################################
ADD_EXECUTABLE(test_cardano_transaction test_cardano_transaction_api.cpp)
target_link_libraries(test_cardano_transaction PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Transaction API" test_cardano_transaction)

################################################################################
# Test the Cardano VRF API (libsodium wrapper)
################################################################################
ADD_EXECUTABLE(test_cardano_vrf_api test_cardano_vrf_api.cpp)
target_link_libraries(test_cardano_vrf_api PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano VRF API" test_cardano_vrf_api)

################################################################################
# Test the Cardano KES API
################################################################################
ADD_EXECUTABLE(test_cardano_kes_api test_cardano_kes_api.cpp)
target_link_libraries(test_cardano_kes_api PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano KES API" test_cardano_kes_api)

################################################################################
# Test the Cardano KES Implementation for Integration with the Haskell code
################################################################################
ADD_EXECUTABLE(test_cardano_kes_integration test_cardano_kes_integration.cpp)
target_link_libraries(test_cardano_kes_integration PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano KES Integration" test_cardano_kes_integration)

################################################################################
# Test Cardano Stake Pool API
################################################################################
ADD_EXECUTABLE(test_cardano_stake_pool test_cardano_stake_pool_api.cpp)
target_link_libraries(test_cardano_stake_pool PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Stake Pool API" test_cardano_stake_pool)

################################################################################
# Test Cardano Utilities API
################################################################################
ADD_EXECUTABLE(test_cardano_util test_cardano_util_api.cpp)
target_link_libraries(test_cardano_util PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Utilities API" test_cardano_util)

################################################################################
# Test Cardano Secure Memory API
################################################################################
ADD_EXECUTABLE(test_cardano_secmem test_cardano_secmem_api.cpp)
target_link_libraries(test_cardano_secmem PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Secure Memory API" test_cardano_secmem)

################################################################################
# Test Cardano Genesis API
################################################################################
ADD_EXECUTABLE(test_cardano_genesis test_cardano_genesis_api.cpp)
target_link_libraries(test_cardano_genesis PRIVATE ${TEST_LIBCARDANO_LIBS})
ADD_TEST("Cardano Genesis API" test_cardano_genesis)

################################################################################
# Test Cardano Curve25519 API
################################################################################
add_executable(test_cardano_tss_internal test_cardano_curve25519_api.cpp)
target_link_libraries(test_cardano_tss_internal PRIVATE
    ${TEST_LIBCARDANO_LIBS}
    Boost::multiprecision
)
add_test("Cardano Curve25519 API" test_cardano_tss_internal)

################################################################################
# Test Cardano Key Splitting: Direct Key Splitting
################################################################################
add_executable(test_cardano_tss_direct test_cardano_tss_api_direct.cpp)
target_link_libraries(test_cardano_tss_direct PRIVATE
    ${TEST_LIBCARDANO_LIBS}
    Boost::multiprecision
)
add_test("Cardano Direct Key Splitting API" test_cardano_tss_direct)

################################################################################
# Test Cardano Key Splitting: Shamir Secret Sharing
################################################################################
add_executable(test_cardano_tss_sss test_cardano_tss_api_sss.cpp)
target_link_libraries(test_cardano_tss_sss PRIVATE
    ${TEST_LIBCARDANO_LIBS}
    Boost::multiprecision
)
add_test("Cardano Shamir Secret Sharing API" test_cardano_tss_sss)

################################################################################
# Aggregate "cardano_tests" target
################################################################################
# The suite is split across several executables, each registered with CTest via
# ADD_TEST above. `cpx test` builds a single target named "<project>_tests"
# (cardano_tests) and then runs ctest, so provide that target as an aggregate
# that compiles every test_* executable. Plain `ctest`/`just test` are
# unaffected. The list is collected automatically so new tests are picked up.
get_property(_cardano_test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
add_custom_target(cardano_tests)
foreach(_target IN LISTS _cardano_test_targets)
    if(_target MATCHES "^test_")
        add_dependencies(cardano_tests ${_target})
        # test_utils.hpp uses Boost.Multiprecision (header-only). A system Boost in
        # /usr/include hid the missing link; the FetchContent Boost needs it explicit.
        target_link_libraries(${_target} PRIVATE Boost::multiprecision)
    endif()
endforeach()

################################################################################
# Public headers: each compiles on its own, clean under strict consumer flags
################################################################################
# One translation unit per public header, built with a stricter warning set than the
# library's own sources (consumers such as Dark Slither's dsmgr compile with these and
# -Werror). A new virtual interface without a virtual destructor, or a C-style cast in a
# header, fails this target, not a downstream build.
if(CMAKE_CXX_COMPILER_ID MATCHES ".*Clang|GNU")
    file(GLOB CARDANO_PUBLIC_HEADERS CONFIGURE_DEPENDS
         "${CMAKE_CURRENT_SOURCE_DIR}/../include/cardano/*.hpp")
    set(CARDANO_HEADER_CHECK_SOURCES)
    foreach(header IN LISTS CARDANO_PUBLIC_HEADERS)
        get_filename_component(name "${header}" NAME)
        set(tu "${CMAKE_CURRENT_BINARY_DIR}/header_check/${name}.cpp")
        file(GENERATE OUTPUT "${tu}" CONTENT "#include <cardano/${name}>\n")
        list(APPEND CARDANO_HEADER_CHECK_SOURCES "${tu}")
    endforeach()
    add_library(cardano_header_check OBJECT ${CARDANO_HEADER_CHECK_SOURCES})
    target_link_libraries(cardano_header_check PRIVATE cardano)
    set_target_properties(cardano_header_check PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
    target_compile_options(cardano_header_check PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
        -Wnon-virtual-dtor -Wold-style-cast -Woverloaded-virtual -Wformat=2
        -Wimplicit-fallthrough -Werror
    )
endif()
