/*
 * Copyright 2026 Google Inc. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// mlkem-native (https://github.com/pq-code-package/mlkem-native, v1.0.0)
// configuration for the FIPS 203 ML-KEM used by the Crypto++ backend of
// src/encryption.cpp (the flatc-wasm build). The OpenSSL backend uses
// OpenSSL 3.5's own ML-KEM instead; both are checked byte for byte against
// each other and against Go's crypto/mlkem
// (wasm/test/test_pqc_and_quantum_he.mjs).
//
// Selected through MLK_CONFIG_FILE by src/mlkem_native_all.c, which builds
// ML-KEM-768 and ML-KEM-1024 in one compilation unit.

#ifndef FLATBUFFERS_MLKEM_NATIVE_CONFIG_H_
#define FLATBUFFERS_MLKEM_NATIVE_CONFIG_H_

#ifndef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 768
#endif

// Public symbols: fb_mlkem768_* and fb_mlkem1024_*.
#define MLK_CONFIG_NAMESPACE_PREFIX fb_mlkem

// One compilation unit: every internal function is static.
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

// flatbuffers calls only the derandomized entry points (keypair_derand,
// enc_derand, dec) and draws the coins from its own CSPRNG. The randomized
// entry points are still compiled; reaching them is a programming error.
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stdint.h>
#include <stdlib.h>

#include "src/sys.h"
static MLK_INLINE void mlk_randombytes(uint8_t* ptr, size_t len) {
  (void)ptr;
  (void)len;
  abort();
}
#endif

#endif  // FLATBUFFERS_MLKEM_NATIVE_CONFIG_H_
