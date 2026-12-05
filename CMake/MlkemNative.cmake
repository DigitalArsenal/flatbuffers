# FIPS 203 ML-KEM-768 / ML-KEM-1024 for the Crypto++ backend of
# src/encryption.cpp (flatc-wasm, and native builds with
# FLATBUFFERS_USE_CRYPTOPP). Crypto++ 8.9 has no ML-KEM; the OpenSSL backend
# uses OpenSSL 3.5's ML-KEM and does not need this.
#
# mlkem-native v1.0.0 (pq-code-package, Apache-2.0 OR ISC OR MIT): the C
# ML-KEM whose arithmetic carries CBMC and HOL-Light proofs and that AWS-LC
# ships. Pinned by commit. Provides the static library target
# flatbuffers_mlkem (src/mlkem_native_all.c) exporting fb_mlkem768_* and
# fb_mlkem1024_*.

include_guard(GLOBAL)
include(FetchContent)
# The project is C++-only; mlkem-native is C.
enable_language(C)

FetchContent_Declare(
  mlkem_native
  GIT_REPOSITORY https://github.com/pq-code-package/mlkem-native.git
  GIT_TAG        048fc2a7a7b4ba0ad4c989c1ac82491aa94d5bfa  # v1.0.0
  # Sources only: mlkem-native builds with a Makefile, and this subdirectory
  # has no CMakeLists.txt, so MakeAvailable only populates. The compilation
  # unit below is all flatbuffers needs.
  SOURCE_SUBDIR  mlkem
)
FetchContent_MakeAvailable(mlkem_native)

if(NOT TARGET flatbuffers_mlkem)
  add_library(flatbuffers_mlkem STATIC
    ${CMAKE_CURRENT_LIST_DIR}/../src/mlkem_native_all.c)
  target_include_directories(flatbuffers_mlkem PRIVATE
    ${mlkem_native_SOURCE_DIR}/mlkem
    ${CMAKE_CURRENT_LIST_DIR}/../src)
  set_target_properties(flatbuffers_mlkem PROPERTIES
    C_STANDARD 99
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON)
  # Third-party code: ML-KEM-512's sampler is compiled but unused.
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(flatbuffers_mlkem PRIVATE -Wno-unused-function)
  endif()
endif()
