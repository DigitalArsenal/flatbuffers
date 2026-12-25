# cmake/BuildWasm.cmake
# WASM build configuration using Emscripten
#
# This module provides a single-command WASM build using ExternalProject.
# It handles fetching, installing, and building with Emscripten automatically.
#
# Usage:
#   cmake -B build -S . -DFLATBUFFERS_BUILD_WASM=ON
#   cmake --build build --target flatc_wasm
#
# Targets:
#   flatc_wasm       - Build WASM module (fetches emsdk if needed)
#   flatc_wasm_npm   - Build npm package with inlined WASM

include(ExternalProject)
include(FetchContent)

# Options
option(FLATBUFFERS_BUILD_WASM "Build WebAssembly version of flatc" OFF)

# =============================================================================
# Standalone Demo Targets (always available, doesn't require WASM build)
# =============================================================================
# These targets run the demo directly with npm, no Emscripten needed
#
# Usage from project root:
#   cmake -B build -S .
#   cmake --build build --target wasm_demo        # Start webserver
#   cmake --build build --target wasm_demo_build  # Build for production
#
# To also build WASM:
#   cmake -B build -S . -DFLATBUFFERS_BUILD_WASM=ON
#   cmake --build build --target wasm_build       # Build WASM modules
#   cmake --build build --target wasm_build_and_serve  # Build + serve

find_program(NPM_EXECUTABLE_DEMO npm)
if(NPM_EXECUTABLE_DEMO)
  set(WASM_DEMO_DIR "${CMAKE_SOURCE_DIR}/wasm/docs")

  # wasm_demo - Start the development webserver (uses pre-built WASM from wasm/dist)
  add_custom_target(wasm_demo
    COMMAND ${NPM_EXECUTABLE_DEMO} install
    COMMAND ${NPM_EXECUTABLE_DEMO} run dev
    WORKING_DIRECTORY ${WASM_DEMO_DIR}
    USES_TERMINAL
    COMMENT "Starting wasm-daflatbuffers demo (http://localhost:3000)"
  )

  # wasm_demo_build - Build the demo for production
  add_custom_target(wasm_demo_build
    COMMAND ${NPM_EXECUTABLE_DEMO} install
    COMMAND ${NPM_EXECUTABLE_DEMO} run build
    WORKING_DIRECTORY ${WASM_DEMO_DIR}
    COMMENT "Building wasm-daflatbuffers demo for production"
  )

  message(STATUS "")
  message(STATUS "=== WASM Demo Targets (no Emscripten required) ===")
  message(STATUS "  wasm_demo            - Start development webserver")
  message(STATUS "  wasm_demo_build      - Build demo for production")
  if(NOT FLATBUFFERS_BUILD_WASM)
    message(STATUS "")
    message(STATUS "To build WASM modules, reconfigure with -DFLATBUFFERS_BUILD_WASM=ON")
  endif()
  message(STATUS "")
endif()

if(NOT FLATBUFFERS_BUILD_WASM)
  return()
endif()

# Configuration
set(EMSDK_VERSION "3.1.74" CACHE STRING "Emscripten SDK version")
set(WASM_OUTPUT_DIR "${CMAKE_BINARY_DIR}/wasm" CACHE PATH "WASM output directory")
set(WASM_NPM_DIR "${CMAKE_SOURCE_DIR}/wasm/dist" CACHE PATH "NPM package output directory")

message(STATUS "=== FlatBuffers WASM Build ===")
message(STATUS "emsdk version: ${EMSDK_VERSION}")

# =============================================================================
# If already running with Emscripten toolchain, build directly
# =============================================================================

if(EMSCRIPTEN)
  message(STATUS "Building with Emscripten ${EMSCRIPTEN_VERSION}")

  # Ensure output directories exist
  file(MAKE_DIRECTORY "${WASM_OUTPUT_DIR}")
  file(MAKE_DIRECTORY "${WASM_NPM_DIR}")

  # Source files
  set(FlatBuffers_WASM_LIBRARY_SRCS ${FlatBuffers_Library_SRCS})
  list(REMOVE_ITEM FlatBuffers_WASM_LIBRARY_SRCS src/he_encryption.cpp)

  set(FlatBuffers_WASM_SRCS
    ${FlatBuffers_WASM_LIBRARY_SRCS}
    src/idl_gen_binary.cpp
    src/idl_gen_text.cpp
    src/idl_gen_cpp.cpp
    src/idl_gen_csharp.cpp
    src/idl_gen_dart.cpp
    src/idl_gen_encryption.cpp
    src/idl_gen_kotlin.cpp
    src/idl_gen_kotlin_kmp.cpp
    src/idl_gen_go.cpp
    src/idl_gen_java.cpp
    src/idl_gen_ts.cpp
    src/idl_gen_php.cpp
    src/idl_gen_python.cpp
    src/idl_gen_lobster.cpp
    src/idl_gen_rust.cpp
    src/idl_gen_fbs.cpp
    src/idl_gen_json_schema.cpp
    src/aligned_compiler.cpp
    src/idl_gen_aligned.cpp
    src/idl_gen_swift.cpp
    src/idl_gen_grpc.cpp
    src/idl_gen_sql.cpp
    src/flatc.cpp
    src/flatc_main.cpp
    src/bfbs_gen_lua.cpp
    src/bfbs_gen_nim.cpp
    src/code_generators.cpp
    src/binary_annotator.cpp
    src/annotated_binary_text_gen.cpp
    include/codegen/python.cc
    grpc/src/compiler/cpp_generator.cc
    grpc/src/compiler/go_generator.cc
    grpc/src/compiler/java_generator.cc
    grpc/src/compiler/python_generator.cc
    grpc/src/compiler/swift_generator.cc
    grpc/src/compiler/ts_generator.cc
    src/flatc_wasm.cpp
    src/encryption.cpp
    src/encryption_emscripten.cpp
    src/wasm_embedded_runtimes.cpp
  )

  # Exported C functions
  set(WASM_EXPORTED_FUNCTIONS
    "_malloc"
    "_free"
    "_wasm_get_version"
    "_wasm_get_last_error"
    "_wasm_clear_error"
    "_wasm_malloc"
    "_wasm_free"
    "_wasm_realloc"
    "_wasm_schema_add"
    "_wasm_schema_remove"
    "_wasm_schema_list"
    "_wasm_schema_count"
    "_wasm_schema_get_name"
    "_wasm_schema_export"
    "_wasm_json_to_binary"
    "_wasm_binary_to_json"
    "_wasm_convert_auto"
    "_wasm_detect_format"
    "_wasm_get_output_ptr"
    "_wasm_get_output_size"
    "_wasm_reserve_output"
    "_wasm_clear_output"
    "_wasm_stream_reset"
    "_wasm_stream_prepare"
    "_wasm_stream_commit"
    "_wasm_stream_size"
    "_wasm_stream_data"
    "_wasm_stream_convert"
    "_wasm_stream_add_schema"
    "_wasm_generate_code"
    "_wasm_get_supported_languages"
    "_wasm_get_language_id"
    # Encryption exports (wasm_crypto_* prefix)
    "_wasm_crypto_get_version"
    "_wasm_crypto_has_cryptopp"
    "_wasm_crypto_has_openssl"
    "_wasm_crypto_inject_entropy"
    "_wasm_crypto_alloc"
    "_wasm_crypto_dealloc"
    "_wasm_crypto_dealloc_secure"
    "_wasm_crypto_encryption_create"
    "_wasm_crypto_encryption_destroy"
    "_wasm_crypto_encrypt_bytes"
    "_wasm_crypto_decrypt_bytes"
    "_wasm_crypto_derive_field_key"
    "_wasm_crypto_derive_field_iv"
    "_wasm_crypto_encrypt_buffer"
    "_wasm_crypto_decrypt_buffer"
    "_wasm_crypto_encrypt_buffer_ex"
    "_wasm_crypto_decrypt_buffer_ex"
    "_wasm_crypto_buffer_cipher_error"
    "_wasm_crypto_derive_buffer_key"
    "_wasm_crypto_sha256"
    "_wasm_crypto_hkdf"
    "_wasm_crypto_x25519_generate_keypair"
    "_wasm_crypto_x25519_shared_secret"
    "_wasm_crypto_secp256k1_generate_keypair"
    "_wasm_crypto_secp256k1_shared_secret"
    "_wasm_crypto_secp256k1_sign"
    "_wasm_crypto_secp256k1_verify"
    "_wasm_crypto_p256_generate_keypair"
    "_wasm_crypto_p256_shared_secret"
    "_wasm_crypto_p256_sign"
    "_wasm_crypto_p256_verify"
    "_wasm_crypto_p384_generate_keypair"
    "_wasm_crypto_p384_shared_secret"
    "_wasm_crypto_p384_sign"
    "_wasm_crypto_p384_verify"
    "_wasm_crypto_ed25519_generate_keypair"
    "_wasm_crypto_ed25519_sign"
    "_wasm_crypto_ed25519_verify"
    "_wasm_crypto_derive_symmetric_key"
    # SDS ENC 1.0.3 post-quantum path
    "_wasm_crypto_has_pqc"
    "_wasm_crypto_kem_sizes"
    "_wasm_crypto_kem_keypair_from_seed"
    "_wasm_crypto_kem_generate_keypair"
    "_wasm_crypto_kem_encapsulate"
    "_wasm_crypto_kem_decapsulate"
    "_wasm_crypto_kem_error"
    "_wasm_crypto_sha3_256"
    "_wasm_crypto_shake256"
    "_wasm_crypto_kdf"
    "_wasm_crypto_aes_gcm_encrypt"
    "_wasm_crypto_aes_gcm_decrypt"
    "_wasm_crypto_encrypt_buffer_gcm"
    "_wasm_crypto_decrypt_buffer_gcm"
    "_wasm_crypto_encrypted_spans"
    # Encrypted conversion exports
    "_wasm_json_to_binary_encrypted"
    "_wasm_binary_to_json_decrypted"
    "_wasm_convert_auto_encrypted"
    "_wasm_stream_set_encryption"
    "_wasm_stream_clear_encryption"
    # Embedded runtime exports
    "_wasm_get_embedded_runtime_json"
    "_wasm_get_embedded_runtime_zip"
    "_wasm_list_embedded_runtimes"
    "_wasm_get_embedded_runtime_info"
  )

  # HE (Homomorphic Encryption) exports - only included when SEAL is enabled
  set(WASM_HE_EXPORTED_FUNCTIONS
    "_wasm_he_context_create_client"
    "_wasm_he_context_create_client_seeded"
    "_wasm_he_context_create_server"
    "_wasm_he_context_destroy"
    "_wasm_he_get_public_key"
    "_wasm_he_get_relin_keys"
    "_wasm_he_get_secret_key"
    "_wasm_he_set_relin_keys"
    "_wasm_he_encrypt_int64"
    "_wasm_he_decrypt_int64"
    "_wasm_he_encrypt_double"
    "_wasm_he_decrypt_double"
    "_wasm_he_add"
    "_wasm_he_sub"
    "_wasm_he_multiply"
    "_wasm_he_negate"
    "_wasm_he_add_plain"
    "_wasm_he_multiply_plain"
    "_wasm_he_context_create_client_ex"
    "_wasm_he_context_create_client_seeded_ex"
    "_wasm_he_security_level"
    "_wasm_he_poly_degree"
    "_wasm_he_coeff_modulus_bits"
    "_wasm_he_noise_budget"
    "_wasm_he_flood_required_budget"
    "_wasm_he_last_error_code"
    "_wasm_he_flood_noise"
    "_wasm_he_encrypt_int64_vector"
    "_wasm_he_decrypt_int64_vector"
  )

  string(JOIN "," EXPORTED_FUNCS_STR ${WASM_EXPORTED_FUNCTIONS})

  # Fetch Crypto++ for encryption support (used by flatc_wasm and flatc_wasm_wasi)
  if(NOT TARGET cryptopp)
    message(STATUS "Fetching Crypto++ for WASM build...")
    FetchContent_Declare(
      cryptopp-cmake
      GIT_REPOSITORY https://github.com/abdes/cryptopp-cmake.git
      GIT_TAG        CRYPTOPP_8_9_0
      GIT_SHALLOW    FALSE  # Pin to tag, not shallow for reproducibility (Task 46)
    )
    set(CRYPTOPP_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(CRYPTOPP_INSTALL OFF CACHE BOOL "" FORCE)
    set(CRYPTOPP_USE_INTERMEDIATE_OBJECTS_TARGET OFF CACHE BOOL "" FORCE)
    set(CRYPTOPP_DISABLE_ASM ON CACHE BOOL "" FORCE)
    set(CRYPTOPP_DISABLE_SSSE3 ON CACHE BOOL "" FORCE)
    set(CRYPTOPP_DISABLE_AESNI ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(cryptopp-cmake)
  endif()

  # FIPS 203 ML-KEM-768/1024 for the Crypto++ backend (Crypto++ has none).
  include(${CMAKE_CURRENT_LIST_DIR}/MlkemNative.cmake)

  # Fetch Brotli for embedded runtime decompression
  if(NOT TARGET brotlidec)
    message(STATUS "Fetching Brotli for embedded runtime decompression...")
    FetchContent_Declare(
      brotli
      GIT_REPOSITORY https://github.com/google/brotli.git
      GIT_TAG        v1.1.0
      GIT_SHALLOW    TRUE
    )
    set(BROTLI_BUNDLED_MODE ON CACHE BOOL "" FORCE)
    set(BROTLI_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(BROTLI_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(brotli)
  endif()

  # Optional: OpenSSL for FIPS compliance (alternative to Crypto++)
  option(FLATBUFFERS_WASM_USE_OPENSSL "Use OpenSSL instead of Crypto++ for FIPS compliance" OFF)
  if(FLATBUFFERS_WASM_USE_OPENSSL)
    if(NOT TARGET OpenSSL::SSL)
      message(STATUS "Fetching OpenSSL for WASM FIPS build...")
      set(OPENSSL_CONFIGURE_OPTIONS no-asm no-tests no-threads no-engine no-dso enable-fips CACHE STRING "" FORCE)
      FetchContent_Declare(
        openssl-cmake
        GIT_REPOSITORY https://github.com/jimmy-park/openssl-cmake.git
        GIT_TAG        main
        GIT_SHALLOW    TRUE
      )
      FetchContent_MakeAvailable(openssl-cmake)
    endif()
  endif()

  # Optional: Microsoft SEAL for Homomorphic Encryption
  option(FLATBUFFERS_WASM_ENABLE_HE "Enable Homomorphic Encryption support via Microsoft SEAL" OFF)
  if(FLATBUFFERS_WASM_ENABLE_HE)
    if(NOT TARGET seal)
      message(STATUS "Fetching Microsoft SEAL for Homomorphic Encryption...")
      FetchContent_Declare(
        seal
        GIT_REPOSITORY https://github.com/microsoft/SEAL.git
        GIT_TAG        v4.1.1
        GIT_SHALLOW    TRUE
      )
      set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
      set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
      set(SEAL_BUILD_BENCH OFF CACHE BOOL "" FORCE)
      set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)
      set(SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT OFF CACHE BOOL "" FORCE)
      FetchContent_MakeAvailable(seal)
    endif()
  endif()

  # Common compile options
  set(WASM_COMPILE_OPTIONS
    -DFLATBUFFERS_LOCALE_INDEPENDENT=0
    -DFLATBUFFERS_NO_ABSOLUTE_PATH_RESOLUTION
  )
  set(WASM_NON_HE_COMPILE_OPTIONS
    ${WASM_COMPILE_OPTIONS}
    -UFLATBUFFERS_HE_USE_SEAL
  )

  # Common link options
  set(WASM_COMMON_LINK_OPTIONS
    -sWASM=1
    -sWASM_BIGINT=1
    -sMODULARIZE=1
    -sEXPORT_NAME=FlatcWasm
    -sALLOW_MEMORY_GROWTH=1
    -sINITIAL_MEMORY=16MB
    -sMAXIMUM_MEMORY=256MB
    -sSTACK_SIZE=1MB
    "-sEXPORTED_FUNCTIONS=[${EXPORTED_FUNCS_STR},_main]"
    -sEXPORTED_RUNTIME_METHODS=ccall,cwrap,getValue,setValue,UTF8ToString,stringToUTF8,lengthBytesUTF8,FS,PATH,callMain,stackSave,stackRestore,HEAPU8
    --bind
    -sENVIRONMENT=web,node
    -sFILESYSTEM=1
    -sFORCE_FILESYSTEM=1
    -sNO_EXIT_RUNTIME=1
    -sINVOKE_RUN=0
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:Release>:-flto>
    $<$<CONFIG:Release>:--strip-debug>
    $<$<CONFIG:Debug>:-g>
    $<$<CONFIG:Debug>:-sASSERTIONS=2>
  )

  # Target: flatc_wasm (separate .js and .wasm files)
  add_executable(flatc_wasm ${FlatBuffers_WASM_SRCS})
  target_compile_features(flatc_wasm PRIVATE cxx_std_17)
  set_target_properties(flatc_wasm PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "flatc"
    SUFFIX ".js"
    RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
  )
  target_include_directories(flatc_wasm PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/grpc
    ${CMAKE_SOURCE_DIR}/src
    ${brotli_SOURCE_DIR}/c/include
  )
  target_compile_options(flatc_wasm PRIVATE ${WASM_NON_HE_COMPILE_OPTIONS} -fexceptions)
  if(FLATBUFFERS_WASM_USE_OPENSSL)
    target_compile_definitions(flatc_wasm PRIVATE FLATBUFFERS_USE_OPENSSL=1)
    target_link_libraries(flatc_wasm PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  else()
    target_compile_definitions(flatc_wasm PRIVATE FLATBUFFERS_USE_CRYPTOPP=1)
    target_link_libraries(flatc_wasm PRIVATE cryptopp flatbuffers_mlkem)
  endif()
  target_link_libraries(flatc_wasm PRIVATE brotlidec brotlicommon)
  target_link_options(flatc_wasm PRIVATE ${WASM_COMMON_LINK_OPTIONS} -sEXPORT_ES6=1 -fexceptions -sDISABLE_EXCEPTION_THROWING=0)

  # Copy TypeScript definitions
  set(TS_TYPES_SRC "${CMAKE_SOURCE_DIR}/ts/flatc-wasm.d.ts")
  if(EXISTS "${TS_TYPES_SRC}")
    add_custom_command(TARGET flatc_wasm POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "${TS_TYPES_SRC}" "${WASM_OUTPUT_DIR}/flatc-wasm.d.ts"
      COMMENT "Copying TypeScript definitions"
    )
  endif()

  # Target: flatc_wasm_inline (single file with inlined WASM)
  add_executable(flatc_wasm_inline ${FlatBuffers_WASM_SRCS})
  target_compile_features(flatc_wasm_inline PRIVATE cxx_std_17)
  set_target_properties(flatc_wasm_inline PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "flatc-inline"
    SUFFIX ".js"
    RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
  )
  target_include_directories(flatc_wasm_inline PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/grpc
    ${CMAKE_SOURCE_DIR}/src
    ${brotli_SOURCE_DIR}/c/include
  )
  target_compile_options(flatc_wasm_inline PRIVATE ${WASM_NON_HE_COMPILE_OPTIONS} -fexceptions)
  if(FLATBUFFERS_WASM_USE_OPENSSL)
    target_compile_definitions(flatc_wasm_inline PRIVATE FLATBUFFERS_USE_OPENSSL=1)
    target_link_libraries(flatc_wasm_inline PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  else()
    target_compile_definitions(flatc_wasm_inline PRIVATE FLATBUFFERS_USE_CRYPTOPP=1)
    target_link_libraries(flatc_wasm_inline PRIVATE cryptopp flatbuffers_mlkem)
  endif()
  target_link_libraries(flatc_wasm_inline PRIVATE brotlidec brotlicommon)
  target_link_options(flatc_wasm_inline PRIVATE ${WASM_COMMON_LINK_OPTIONS} -sEXPORT_ES6=1 -sSINGLE_FILE=1 -fexceptions -sDISABLE_EXCEPTION_THROWING=0)

  # Target: flatc_wasm_npm (build npm package)
  set(CJS_WRAPPER_CONTENT
"// CommonJS wrapper for flatc-wasm
// Auto-generated - do not edit
const createModule = require('./flatc-wasm.js').default || require('./flatc-wasm.js');
module.exports = createModule;
module.exports.default = createModule;
")
  file(WRITE "${CMAKE_BINARY_DIR}/flatc-wasm.cjs.in" "${CJS_WRAPPER_CONTENT}")

  # Target: flatc_wasm_he (with Homomorphic Encryption support via SEAL)
  if(FLATBUFFERS_WASM_ENABLE_HE)
    # Combine base exports with HE exports
    set(WASM_HE_ALL_EXPORTS ${WASM_EXPORTED_FUNCTIONS} ${WASM_HE_EXPORTED_FUNCTIONS})
    string(JOIN "," HE_EXPORTED_FUNCS_STR ${WASM_HE_ALL_EXPORTS})

    # HE-specific source files. FlatBuffers_WASM_SRCS leaves he_encryption.cpp
    # out so the non-HE targets build without SEAL; only this target adds it.
    set(FlatBuffers_WASM_HE_SRCS
      ${FlatBuffers_WASM_SRCS}
      src/he_encryption.cpp
    )

    add_executable(flatc_wasm_he ${FlatBuffers_WASM_HE_SRCS})
    target_compile_features(flatc_wasm_he PRIVATE cxx_std_17)
    set_target_properties(flatc_wasm_he PROPERTIES
      CXX_STANDARD 17
      CXX_STANDARD_REQUIRED ON
      CXX_EXTENSIONS OFF
      OUTPUT_NAME "flatc-he"
      SUFFIX ".js"
      RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
    )
    target_include_directories(flatc_wasm_he PRIVATE
      ${CMAKE_SOURCE_DIR}/include
      ${CMAKE_SOURCE_DIR}/grpc
      ${CMAKE_SOURCE_DIR}/src
      ${brotli_SOURCE_DIR}/c/include
    )
    target_compile_options(flatc_wasm_he PRIVATE ${WASM_COMPILE_OPTIONS} -fexceptions)
    target_compile_definitions(flatc_wasm_he PRIVATE
      FLATBUFFERS_USE_CRYPTOPP=1
      FLATBUFFERS_HE_USE_SEAL=1
    )
    target_link_libraries(flatc_wasm_he PRIVATE cryptopp flatbuffers_mlkem brotlidec brotlicommon seal)

    # HE-specific link options with larger memory for SEAL. The post-quantum
    # default context is n = 16384 (four times the old n = 8192) and n = 32768
    # is supported: its client keys alone are about 150 MB for three lanes.
    # 2 GB keeps every pointer below 2^31 for the JavaScript i32 glue.
    set(WASM_HE_LINK_OPTIONS
      -sWASM=1
      -sWASM_BIGINT=1
      -sMODULARIZE=1
      -sEXPORT_NAME=FlatcWasmHE
      -sALLOW_MEMORY_GROWTH=1
      -sINITIAL_MEMORY=64MB
      -sMAXIMUM_MEMORY=2GB
      -sSTACK_SIZE=2MB
      "-sEXPORTED_FUNCTIONS=[${HE_EXPORTED_FUNCS_STR},_main]"
      -sEXPORTED_RUNTIME_METHODS=ccall,cwrap,getValue,setValue,UTF8ToString,stringToUTF8,lengthBytesUTF8,FS,PATH,callMain,stackSave,stackRestore,HEAPU8
      --bind
      -sENVIRONMENT=web,node
      -sFILESYSTEM=1
      -sFORCE_FILESYSTEM=1
      -sNO_EXIT_RUNTIME=1
      -sINVOKE_RUN=0
      -sEXPORT_ES6=1
      -sSINGLE_FILE=1
      -fexceptions
      -sDISABLE_EXCEPTION_THROWING=0
      $<$<CONFIG:Release>:-O3>
      $<$<CONFIG:Release>:-flto>
      $<$<CONFIG:Debug>:-g>
      $<$<CONFIG:Debug>:-sASSERTIONS=2>
    )
    target_link_options(flatc_wasm_he PRIVATE ${WASM_HE_LINK_OPTIONS})

    message(STATUS "  flatc_wasm_he     - With Homomorphic Encryption (SEAL) -> ${WASM_OUTPUT_DIR}/")
  endif()

  if(FLATBUFFERS_WASM_ENABLE_HE)
    set(WASM_NPM_BUILD_TARGET flatc_wasm_he)
    set(WASM_NPM_SOURCE_JS "${WASM_OUTPUT_DIR}/flatc-he.js")
  else()
    set(WASM_NPM_BUILD_TARGET flatc_wasm_inline)
    set(WASM_NPM_SOURCE_JS "${WASM_OUTPUT_DIR}/flatc-inline.js")
  endif()

  add_custom_target(flatc_wasm_npm ALL
    DEPENDS ${WASM_NPM_BUILD_TARGET}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WASM_NPM_SOURCE_JS}" "${WASM_NPM_DIR}/flatc-wasm.js"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_BINARY_DIR}/flatc-wasm.cjs.in" "${WASM_NPM_DIR}/flatc-wasm.cjs"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_SOURCE_DIR}/ts/flatc-wasm.d.ts" "${WASM_NPM_DIR}/flatc-wasm.d.ts"
    COMMENT "NPM package created in ${WASM_NPM_DIR}"
  )

  # Test targets
  find_program(NODE_EXECUTABLE node)
  if(NODE_EXECUTABLE)
    add_custom_target(flatc_wasm_test
      DEPENDS flatc_wasm
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_comprehensive.mjs"
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
      COMMENT "Running WASM tests..."
    )
    add_custom_target(flatc_wasm_test_all
      DEPENDS flatc_wasm
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_comprehensive.mjs"
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_json_schema.mjs"
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_all_types.mjs"
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_io_methods.mjs"
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/wasm/test/test_runner.mjs"
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
      COMMENT "Running all WASM tests..."
    )
    add_custom_target(flatc_wasm_test_parity
      DEPENDS flatc_wasm flatc
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_native_parity.mjs"
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
      COMMENT "Running WASM vs native parity tests..."
    )
    add_custom_target(flatc_wasm_benchmark
      DEPENDS flatc_wasm
      COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_benchmark.mjs"
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
      COMMENT "Running WASM benchmarks..."
    )
  endif()

  message(STATUS "")
  message(STATUS "WASM targets configured (direct Emscripten build):")
  message(STATUS "  flatc_wasm        - Separate .js/.wasm files -> ${WASM_OUTPUT_DIR}/")
  message(STATUS "  flatc_wasm_inline - Single file (inlined WASM) -> ${WASM_OUTPUT_DIR}/")
  message(STATUS "  flatc_wasm_npm    - NPM package -> ${WASM_NPM_DIR}/")
  if(NODE_EXECUTABLE)
    message(STATUS "  flatc_wasm_test   - Run basic tests")
    message(STATUS "  flatc_wasm_test_all - Run all tests")
    message(STATUS "  flatc_wasm_test_parity - Run WASM vs native parity tests")
    message(STATUS "  flatc_wasm_benchmark - Run benchmarks")
  endif()
  message(STATUS "")

  # =============================================================================
  # WASI Target: Standalone WASM module for use with WASI runtimes (Go, Rust, etc.)
  # =============================================================================

  # Source files for WASI encryption module (minimal, no Emscripten dependencies)
  set(FlatBuffers_WASI_SRCS
    ${CMAKE_SOURCE_DIR}/src/encryption.cpp
    ${CMAKE_SOURCE_DIR}/src/encryption_wasi.cpp
  )

  # Exported functions for WASI - comprehensive crypto API
  set(WASI_EXPORTED_FUNCTIONS
    # Memory management
    "_malloc"
    "_free"
    "_wasi_alloc"
    "_wasi_dealloc"
    # Module info
    "_wasi_get_version"
    "_wasi_has_cryptopp"
    # Entropy management
    "_wasi_inject_entropy"
    # Symmetric encryption (AES-256-CTR)
    "_wasi_encryption_create"
    "_wasi_encryption_destroy"
    "_wasi_encrypt_bytes"
    "_wasi_decrypt_bytes"
    "_wasi_derive_field_key"
    "_wasi_derive_field_iv"
    # Hash functions
    "_wasi_sha256"
    "_wasi_hkdf"
    # X25519 key exchange
    "_wasi_x25519_generate_keypair"
    "_wasi_x25519_shared_secret"
    # secp256k1 (Bitcoin/Ethereum)
    "_wasi_secp256k1_generate_keypair"
    "_wasi_secp256k1_shared_secret"
    "_wasi_secp256k1_sign"
    "_wasi_secp256k1_verify"
    # P-256 (NIST)
    "_wasi_p256_generate_keypair"
    "_wasi_p256_shared_secret"
    "_wasi_p256_sign"
    "_wasi_p256_verify"
    # P-384 (NIST, higher security)
    "_wasi_p384_generate_keypair"
    "_wasi_p384_shared_secret"
    "_wasi_p384_sign"
    "_wasi_p384_verify"
    # Ed25519 signatures
    "_wasi_ed25519_generate_keypair"
    "_wasi_ed25519_sign"
    "_wasi_ed25519_verify"
    # Key derivation
    "_wasi_derive_symmetric_key"
  )
  string(JOIN "," WASI_EXPORTED_FUNCS_STR ${WASI_EXPORTED_FUNCTIONS})

  # Target: flatc_wasm_wasi (standalone WASI module)
  add_executable(flatc_wasm_wasi ${FlatBuffers_WASI_SRCS})
  target_compile_features(flatc_wasm_wasi PRIVATE cxx_std_17)
  set_target_properties(flatc_wasm_wasi PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "flatc-encryption"
    SUFFIX ".wasm"
    RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
  )
  target_include_directories(flatc_wasm_wasi PRIVATE
    ${CMAKE_SOURCE_DIR}/include
  )
  target_compile_definitions(flatc_wasm_wasi PRIVATE
    FLATBUFFERS_WASI=1
    FLATBUFFERS_USE_CRYPTOPP=1
  )
  # Enable exception catching (to handle Crypto++ exceptions) but disable throwing
  # This allows try/catch to work but uncaught exceptions will abort
  target_compile_options(flatc_wasm_wasi PRIVATE
    -fexceptions
  )
  target_link_libraries(flatc_wasm_wasi PRIVATE cryptopp flatbuffers_mlkem)
  target_link_options(flatc_wasm_wasi PRIVATE
    -sSTANDALONE_WASM=1
    -sPURE_WASI=1
    -sWASM=1
    -sERROR_ON_UNDEFINED_SYMBOLS=0
    "-sEXPORTED_FUNCTIONS=[${WASI_EXPORTED_FUNCS_STR}]"
    -sALLOW_MEMORY_GROWTH=1
    -sINITIAL_MEMORY=16MB
    -sMAXIMUM_MEMORY=256MB
    -sSTACK_SIZE=1MB
    -fexceptions
    -sDISABLE_EXCEPTION_THROWING=0
    --no-entry
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:Release>:-flto>
    $<$<CONFIG:Release>:--strip-debug>
    $<$<CONFIG:Debug>:-g>
  )

  message(STATUS "  flatc_wasm_wasi   - WASI standalone module (with Crypto++) -> ${WASM_OUTPUT_DIR}/")

  # =============================================================================
  # WASI Target: JSON <-> FlatBuffer converter (flatc-wasi.wasm)
  # =============================================================================
  # Imports only wasi_snapshot_preview1, so WasmEdge, wasmtime and Node's WASI
  # load it without JS glue. Export contract: wasm/WASI.md.
  set(FlatBuffers_WASI_CONVERTER_SRCS
    ${CMAKE_SOURCE_DIR}/src/flatc_wasm_wasi.cpp
    ${CMAKE_SOURCE_DIR}/src/idl_parser.cpp
    ${CMAKE_SOURCE_DIR}/src/idl_gen_text.cpp
    ${CMAKE_SOURCE_DIR}/src/reflection.cpp
    ${CMAKE_SOURCE_DIR}/src/util.cpp
    ${CMAKE_SOURCE_DIR}/src/options.cpp
    ${CMAKE_SOURCE_DIR}/src/encryption.cpp
  )
  set(WASI_CONVERTER_EXPORTED_FUNCTIONS
    "_malloc"
    "_free"
    "_flatc_abi_version"
    "_flatc_version"
    "_flatc_last_error_ptr"
    "_flatc_last_error_len"
    "_flatc_vfs_put"
    "_flatc_vfs_remove"
    "_flatc_vfs_clear"
    "_flatc_schema_add"
    "_flatc_schema_remove"
    "_flatc_json_to_binary"
    "_flatc_binary_to_json"
    "_flatc_encrypted_spans"
  )
  string(JOIN "," WASI_CONVERTER_EXPORTS_STR ${WASI_CONVERTER_EXPORTED_FUNCTIONS})

  add_executable(flatc_wasi ${FlatBuffers_WASI_CONVERTER_SRCS})
  set_target_properties(flatc_wasi PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    OUTPUT_NAME "flatc-wasi"
    SUFFIX ".wasm"
    RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
  )
  target_include_directories(flatc_wasi PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
  )
  # NDEBUG in every configuration: a failed FlatBuffers assert aborts, and the
  # contract is that errors return status codes instead of trapping.
  target_compile_definitions(flatc_wasi PRIVATE
    NDEBUG
    FLATBUFFERS_LOCALE_INDEPENDENT=0
    FLATBUFFERS_NO_ABSOLUTE_PATH_RESOLUTION
  )
  # No exceptions: Emscripten's JS exception support would add env imports.
  target_compile_options(flatc_wasi PRIVATE -fno-exceptions)
  # Only the search for (encrypted) fields is used from encryption.cpp, so it
  # needs no crypto library; the host does the encryption.
  target_compile_options(flatc_wasi PRIVATE -UFLATBUFFERS_USE_OPENSSL)
  target_link_options(flatc_wasi PRIVATE
    -sSTANDALONE_WASM=1
    -sPURE_WASI=1
    -sWASM=1
    -sERROR_ON_UNDEFINED_SYMBOLS=1
    "-sEXPORTED_FUNCTIONS=[${WASI_CONVERTER_EXPORTS_STR}]"
    -sALLOW_MEMORY_GROWTH=1
    -sINITIAL_MEMORY=4MB
    -sMAXIMUM_MEMORY=2GB
    -sSTACK_SIZE=1MB
    -fno-exceptions
    --no-entry
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:Release>:--strip-debug>
    $<$<CONFIG:Debug>:-g>
  )

  # Copies the module into the npm package with its sha256.
  file(WRITE "${CMAKE_BINARY_DIR}/flatc-wasi-sha256.cmake"
"file(SHA256 \"\${INPUT}\" digest)
file(WRITE \"\${OUTPUT}\" \"\${digest}  flatc-wasi.wasm\\n\")
")
  add_custom_target(flatc_wasi_npm
    DEPENDS flatc_wasi
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WASM_OUTPUT_DIR}/flatc-wasi.wasm" "${WASM_NPM_DIR}/flatc-wasi.wasm"
    COMMAND ${CMAKE_COMMAND} "-DINPUT=${WASM_NPM_DIR}/flatc-wasi.wasm" "-DOUTPUT=${WASM_NPM_DIR}/flatc-wasi.wasm.sha256" -P "${CMAKE_BINARY_DIR}/flatc-wasi-sha256.cmake"
    COMMENT "Copying flatc-wasi.wasm into ${WASM_NPM_DIR}"
  )
  add_dependencies(flatc_wasm_npm flatc_wasi_npm)

  message(STATUS "  flatc_wasi        - WASI JSON/FlatBuffer converter -> ${WASM_OUTPUT_DIR}/flatc-wasi.wasm")

  # Target: flatc_wasm_wasi_he (WASI standalone module with HE support)
  if(FLATBUFFERS_WASM_ENABLE_HE)
    # WASI HE exported functions
    set(WASI_HE_EXPORTED_FUNCTIONS
      "_wasi_he_context_create_client"
      "_wasi_he_context_create_client_seeded"
      "_wasi_he_context_create_server"
      "_wasi_he_context_destroy"
      "_wasi_he_get_public_key"
      "_wasi_he_get_relin_keys"
      "_wasi_he_get_secret_key"
      "_wasi_he_set_relin_keys"
      "_wasi_he_encrypt_int64"
      "_wasi_he_decrypt_int64"
      "_wasi_he_encrypt_double"
      "_wasi_he_decrypt_double"
      "_wasi_he_add"
      "_wasi_he_sub"
      "_wasi_he_multiply"
      "_wasi_he_negate"
      "_wasi_he_add_plain"
      "_wasi_he_multiply_plain"
    )

    # Combine base WASI exports with HE exports
    set(WASI_HE_ALL_EXPORTS ${WASI_EXPORTED_FUNCTIONS} ${WASI_HE_EXPORTED_FUNCTIONS})
    string(JOIN "," WASI_HE_EXPORTED_FUNCS_STR ${WASI_HE_ALL_EXPORTS})

    # WASI HE source files
    set(FlatBuffers_WASI_HE_SRCS
      ${FlatBuffers_WASI_SRCS}
      ${CMAKE_SOURCE_DIR}/src/he_encryption.cpp
      ${CMAKE_SOURCE_DIR}/src/he_encryption_wasi.cpp
    )

    add_executable(flatc_wasm_wasi_he ${FlatBuffers_WASI_HE_SRCS})
    target_compile_features(flatc_wasm_wasi_he PRIVATE cxx_std_17)
    set_target_properties(flatc_wasm_wasi_he PROPERTIES
      CXX_STANDARD 17
      CXX_STANDARD_REQUIRED ON
      CXX_EXTENSIONS OFF
      OUTPUT_NAME "flatc-encryption-he"
      SUFFIX ".wasm"
      RUNTIME_OUTPUT_DIRECTORY "${WASM_OUTPUT_DIR}"
    )
    target_include_directories(flatc_wasm_wasi_he PRIVATE
      ${CMAKE_SOURCE_DIR}/include
    )
    target_compile_definitions(flatc_wasm_wasi_he PRIVATE
      FLATBUFFERS_WASI=1
      FLATBUFFERS_USE_CRYPTOPP=1
      FLATBUFFERS_HE_USE_SEAL=1
    )
    target_compile_options(flatc_wasm_wasi_he PRIVATE -fexceptions)
    target_link_libraries(flatc_wasm_wasi_he PRIVATE cryptopp flatbuffers_mlkem seal)
    target_link_options(flatc_wasm_wasi_he PRIVATE
      -sSTANDALONE_WASM=1
      -sPURE_WASI=1
      -sWASM=1
      -sERROR_ON_UNDEFINED_SYMBOLS=0
      "-sEXPORTED_FUNCTIONS=[${WASI_HE_EXPORTED_FUNCS_STR}]"
      -sALLOW_MEMORY_GROWTH=1
      -sINITIAL_MEMORY=64MB
      -sMAXIMUM_MEMORY=2GB
      -sSTACK_SIZE=2MB
      -fexceptions
      -sDISABLE_EXCEPTION_THROWING=0
      --no-entry
      $<$<CONFIG:Release>:-O3>
      $<$<CONFIG:Release>:-flto>
      $<$<CONFIG:Release>:--strip-debug>
      $<$<CONFIG:Debug>:-g>
    )

    message(STATUS "  flatc_wasm_wasi_he - WASI standalone module with HE (SEAL) -> ${WASM_OUTPUT_DIR}/")
  endif()

  # Browser example targets (also available in Emscripten build)
  find_program(NPM_EXECUTABLE npm)
  if(NPM_EXECUTABLE AND NODE_EXECUTABLE)
    set(BROWSER_WALLET_DIR "${CMAKE_SOURCE_DIR}/wasm/docs")

    add_custom_target(browser_wallet_install
      COMMAND ${NPM_EXECUTABLE} install
      WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
      COMMENT "Installing wasm-daflatbuffers npm dependencies"
    )

    add_custom_target(browser_wallet_setup
      COMMAND ${CMAKE_COMMAND} -E make_directory "${BROWSER_WALLET_DIR}/public"
      COMMAND ${CMAKE_COMMAND} -E create_symlink
        "${WASM_OUTPUT_DIR}/flatc-encryption.wasm"
        "${BROWSER_WALLET_DIR}/public/flatc-encryption.wasm"
      DEPENDS browser_wallet_install
      COMMENT "Setting up wasm-daflatbuffers WASM files"
    )

    add_custom_target(browser_wallet_serve
      COMMAND ${NPM_EXECUTABLE} run dev
      WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
      DEPENDS browser_wallet_setup
      USES_TERMINAL
      COMMENT "Starting wasm-daflatbuffers development server (http://localhost:3000)"
    )

    add_custom_target(browser_wallet_build
      COMMAND ${NPM_EXECUTABLE} run build
      WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
      DEPENDS browser_wallet_setup
      COMMENT "Building wasm-daflatbuffers for production"
    )

    add_custom_target(browser_examples DEPENDS browser_wallet_serve)

    # Convenience targets for building WASM and serving
    # wasm_build - Build all WASM modules
    add_custom_target(wasm_build
      DEPENDS flatc_wasm flatc_wasm_wasi
      COMMENT "Building all WASM modules"
    )

    # wasm_build_and_serve - Build WASM then start webserver
    add_custom_target(wasm_build_and_serve
      DEPENDS flatc_wasm_wasi browser_wallet_install
      COMMAND ${CMAKE_COMMAND} -E make_directory "${BROWSER_WALLET_DIR}/public"
      COMMAND ${CMAKE_COMMAND} -E create_symlink
        "${WASM_OUTPUT_DIR}/flatc-encryption.wasm"
        "${BROWSER_WALLET_DIR}/public/flatc-encryption.wasm"
      COMMAND ${NPM_EXECUTABLE} run dev
      WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
      USES_TERMINAL
      COMMENT "Building WASM and starting development server (http://localhost:3000)"
    )

    message(STATUS "")
    message(STATUS "Browser example targets:")
    message(STATUS "  browser_wallet_serve - Start crypto wallet demo (port 3000)")
    message(STATUS "  browser_wallet_build - Build wallet demo for production")
    message(STATUS "  browser_examples     - Start all browser demos")
    message(STATUS "")
    message(STATUS "Convenience targets:")
    message(STATUS "  wasm_build           - Build all WASM modules")
    message(STATUS "  wasm_build_and_serve - Build WASM then start webserver")
  endif()

  return()
endif()

# =============================================================================
# Not running with Emscripten - use ExternalProject for automated build
# =============================================================================

message(STATUS "Configuring WASM build via ExternalProject...")

# Fetch emsdk
FetchContent_Declare(
  emsdk
  GIT_REPOSITORY https://github.com/emscripten-core/emsdk.git
  GIT_TAG        ${EMSDK_VERSION}
  GIT_SHALLOW    TRUE
  SOURCE_SUBDIR  "_no_cmake_"
)
FetchContent_MakeAvailable(emsdk)
set(EMSDK_ROOT "${emsdk_SOURCE_DIR}")

message(STATUS "emsdk location: ${EMSDK_ROOT}")

# Ensure output directories exist
file(MAKE_DIRECTORY "${WASM_OUTPUT_DIR}")
file(MAKE_DIRECTORY "${WASM_NPM_DIR}")

# Toolchain file path
set(EMSCRIPTEN_TOOLCHAIN "${EMSDK_ROOT}/upstream/emscripten/cmake/Modules/Platform/Emscripten.cmake")

# Create the build script that will be run by ExternalProject
set(WASM_BUILD_SCRIPT "${CMAKE_BINARY_DIR}/wasm_build.sh")
file(WRITE "${WASM_BUILD_SCRIPT}"
"#!/bin/bash
set -e

EMSDK_ROOT=\"${EMSDK_ROOT}\"
SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"
BUILD_DIR=\"${CMAKE_BINARY_DIR}/wasm-build\"
OUTPUT_DIR=\"${WASM_OUTPUT_DIR}\"
NPM_DIR=\"${WASM_NPM_DIR}\"
BUILD_TYPE=\"${CMAKE_BUILD_TYPE}\"

# Install emsdk if needed
if [ ! -f \"\$EMSDK_ROOT/upstream/emscripten/emcc\" ]; then
  echo \"Installing Emscripten ${EMSDK_VERSION}...\"
  cd \"\$EMSDK_ROOT\"
  ./emsdk install ${EMSDK_VERSION}
  ./emsdk activate ${EMSDK_VERSION}
fi

# Source emsdk environment
source \"\$EMSDK_ROOT/emsdk_env.sh\" 2>/dev/null

# Configure
echo \"Configuring WASM build...\"
cmake -B \"\$BUILD_DIR\" -S \"\$SOURCE_DIR\" \\
  -DFLATBUFFERS_BUILD_WASM=ON \\
  -DFLATBUFFERS_BUILD_TESTS=OFF \\
  -DFLATBUFFERS_BUILD_FLATC=OFF \\
  -DFLATBUFFERS_USE_SEAL=${FLATBUFFERS_USE_SEAL} \\
  -DFLATBUFFERS_WASM_ENABLE_HE=${FLATBUFFERS_WASM_ENABLE_HE} \\
  -DCMAKE_BUILD_TYPE=\"\${BUILD_TYPE:-Release}\" \\
  -DCMAKE_TOOLCHAIN_FILE=\"\$EMSDK_ROOT/upstream/emscripten/cmake/Modules/Platform/Emscripten.cmake\" \\
  -DWASM_OUTPUT_DIR=\"\$OUTPUT_DIR\" \\
  -DWASM_NPM_DIR=\"\$NPM_DIR\"

# Build target passed as argument, default to flatc_wasm
TARGET=\"\${1:-flatc_wasm}\"
echo \"Building \$TARGET...\"
cmake --build \"\$BUILD_DIR\" --target \"\$TARGET\" -j

echo \"Build complete!\"
")
file(CHMOD "${WASM_BUILD_SCRIPT}" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)

# Create targets that invoke the build script
add_custom_target(flatc_wasm
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasm
  COMMENT "Building WASM module..."
  USES_TERMINAL
)

add_custom_target(flatc_wasm_inline
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasm_inline
  COMMENT "Building WASM module (inlined)..."
  USES_TERMINAL
)

add_custom_target(flatc_wasm_npm
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasm_npm
  COMMENT "Building WASM npm package..."
  USES_TERMINAL
)

add_custom_target(flatc_wasm_wasi
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasm_wasi
  COMMENT "Building WASI standalone module..."
  USES_TERMINAL
)

add_custom_target(flatc_wasm_wasi_he
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasm_wasi_he
  COMMENT "Building WASI standalone module with HE..."
  USES_TERMINAL
)

add_custom_target(flatc_wasi
  COMMAND bash "${WASM_BUILD_SCRIPT}" flatc_wasi_npm
  COMMENT "Building WASI JSON/FlatBuffer converter..."
  USES_TERMINAL
)

# Test targets
find_program(NODE_EXECUTABLE node)
if(NODE_EXECUTABLE)
  add_custom_target(flatc_wasm_test
    DEPENDS flatc_wasm
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_comprehensive.mjs"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Running WASM tests..."
  )
  add_custom_target(flatc_wasm_test_all
    DEPENDS flatc_wasm
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_comprehensive.mjs"
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_json_schema.mjs"
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_all_types.mjs"
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_io_methods.mjs"
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/wasm/test/test_runner.mjs"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Running all WASM tests..."
  )
  add_custom_target(flatc_wasm_test_parity
    DEPENDS flatc_wasm flatc
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_native_parity.mjs"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Running WASM vs native parity tests..."
  )
  add_custom_target(flatc_wasm_benchmark
    DEPENDS flatc_wasm
    COMMAND ${NODE_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tests/wasm/test_benchmark.mjs"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Running WASM benchmarks..."
  )
endif()

message(STATUS "")
message(STATUS "WASM targets configured (via build script):")
message(STATUS "  flatc_wasm        - Build WASM module (separate files)")
message(STATUS "  flatc_wasm_inline - Build WASM module (single file)")
message(STATUS "  flatc_wasm_npm    - Build npm package")
message(STATUS "  flatc_wasm_wasi   - Build WASI standalone module")
message(STATUS "  flatc_wasm_wasi_he - Build WASI standalone module with HE")
message(STATUS "  flatc_wasi        - Build WASI JSON/FlatBuffer converter")
if(NODE_EXECUTABLE)
  message(STATUS "  flatc_wasm_test   - Run basic tests")
  message(STATUS "  flatc_wasm_test_all - Run all tests")
  message(STATUS "  flatc_wasm_test_parity - Run WASM vs native parity tests")
  message(STATUS "  flatc_wasm_benchmark - Run benchmarks")
endif()
message(STATUS "")
message(STATUS "Build with: cmake --build . --target flatc_wasm")
message(STATUS "")

# =============================================================================
# Browser Example Targets
# =============================================================================

find_program(NPM_EXECUTABLE npm)

if(NPM_EXECUTABLE AND NODE_EXECUTABLE)
  set(BROWSER_WALLET_DIR "${CMAKE_SOURCE_DIR}/wasm/docs")

  # Browser wallet demo - install dependencies
  add_custom_target(browser_wallet_install
    COMMAND ${NPM_EXECUTABLE} install
    WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
    COMMENT "Installing wasm-daflatbuffers npm dependencies"
  )

  # Browser wallet demo - setup (symlink WASM files)
  add_custom_target(browser_wallet_setup
    COMMAND ${CMAKE_COMMAND} -E make_directory "${BROWSER_WALLET_DIR}/public"
    COMMAND ${CMAKE_COMMAND} -E create_symlink
      "${WASM_OUTPUT_DIR}/flatc-encryption.wasm"
      "${BROWSER_WALLET_DIR}/public/flatc-encryption.wasm"
    DEPENDS browser_wallet_install
    COMMENT "Setting up wasm-daflatbuffers WASM files"
  )

  # Browser wallet demo - serve (development mode)
  add_custom_target(browser_wallet_serve
    COMMAND ${NPM_EXECUTABLE} run dev
    WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
    DEPENDS browser_wallet_setup
    USES_TERMINAL
    COMMENT "Starting wasm-daflatbuffers development server (http://localhost:3000)"
  )

  # Browser wallet demo - build for production
  add_custom_target(browser_wallet_build
    COMMAND ${NPM_EXECUTABLE} run build
    WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
    DEPENDS browser_wallet_setup
    COMMENT "Building wasm-daflatbuffers for production"
  )

  # Combined browser examples target
  add_custom_target(browser_examples
    DEPENDS browser_wallet_serve
    COMMENT "Starting browser examples"
  )

  # Streaming Dispatcher WASM module (lightweight, for browser demos)
  set(STREAMING_DISPATCHER_SRC "${CMAKE_SOURCE_DIR}/wasm/src/streaming-dispatcher.cpp")
  set(STREAMING_DISPATCHER_OUT "${BROWSER_WALLET_DIR}/public/streaming-dispatcher.js")
  set(STREAMING_DISPATCHER_SCRIPT "${CMAKE_BINARY_DIR}/build_streaming_dispatcher.sh")

  # Create build script for streaming dispatcher
  file(WRITE "${STREAMING_DISPATCHER_SCRIPT}"
"#!/bin/bash
set -e
source \"${EMSDK_ROOT}/emsdk_env.sh\" 2>/dev/null
emcc \"${STREAMING_DISPATCHER_SRC}\" \\
  -o \"${STREAMING_DISPATCHER_OUT}\" \\
  -std=c++17 -O2 \\
  -I\"${CMAKE_SOURCE_DIR}/wasm/src\" \\
  -sEXPORTED_FUNCTIONS=\"['_dispatcher_init','_dispatcher_reset','_dispatcher_get_type_count','_dispatcher_register_type','_dispatcher_find_type','_dispatcher_get_input_buffer','_dispatcher_get_input_buffer_size','_dispatcher_push_bytes','_dispatcher_get_message_count','_dispatcher_get_total_received','_dispatcher_get_message','_dispatcher_get_latest_message','_dispatcher_clear_messages','_dispatcher_get_type_file_id','_dispatcher_get_type_buffer','_dispatcher_get_type_message_size','_dispatcher_get_type_capacity','_malloc','_free']\" \\
  -sEXPORTED_RUNTIME_METHODS=\"['HEAPU8','getValue','setValue','UTF8ToString']\" \\
  -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME='createStreamingDispatcher' \\
  -sALLOW_MEMORY_GROWTH=1 -sINITIAL_MEMORY=4194304 -sMAXIMUM_MEMORY=536870912 \\
  -sNO_EXIT_RUNTIME=1 --no-entry
echo \"Streaming dispatcher WASM built: ${STREAMING_DISPATCHER_OUT}\"
")
  file(CHMOD "${STREAMING_DISPATCHER_SCRIPT}" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)

  add_custom_command(
    OUTPUT "${STREAMING_DISPATCHER_OUT}"
    COMMAND bash "${STREAMING_DISPATCHER_SCRIPT}"
    DEPENDS "${STREAMING_DISPATCHER_SRC}"
    COMMENT "Building streaming-dispatcher WASM module"
    VERBATIM
  )

  add_custom_target(streaming_dispatcher_wasm
    DEPENDS "${STREAMING_DISPATCHER_OUT}"
    COMMENT "Streaming dispatcher WASM built"
  )

  # Convenience targets for building WASM and serving
  # wasm_build - Build all WASM modules
  add_custom_target(wasm_build
    DEPENDS flatc_wasm flatc_wasm_wasi
    COMMENT "Building all WASM modules"
  )

  # wasm_build_and_serve - Build WASM then start webserver
  add_custom_target(wasm_build_and_serve
    DEPENDS flatc_wasm_wasi browser_wallet_install
    COMMAND ${CMAKE_COMMAND} -E make_directory "${BROWSER_WALLET_DIR}/public"
    COMMAND ${CMAKE_COMMAND} -E create_symlink
      "${WASM_OUTPUT_DIR}/flatc-encryption.wasm"
      "${BROWSER_WALLET_DIR}/public/flatc-encryption.wasm"
    COMMAND ${NPM_EXECUTABLE} run dev
    WORKING_DIRECTORY ${BROWSER_WALLET_DIR}
    USES_TERMINAL
    COMMENT "Building WASM and starting development server (http://localhost:3000)"
  )

  message(STATUS "Browser example targets:")
  message(STATUS "  browser_wallet_serve - Start crypto wallet demo (port 3000)")
  message(STATUS "  browser_wallet_build - Build wallet demo for production")
  message(STATUS "  browser_examples     - Start all browser demos")
  message(STATUS "")
  message(STATUS "Convenience targets:")
  message(STATUS "  wasm_build           - Build all WASM modules")
  message(STATUS "  wasm_build_and_serve - Build WASM then start webserver")
  message(STATUS "")
endif()
