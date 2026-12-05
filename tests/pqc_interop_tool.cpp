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

// Native side of wasm/test/test_pqc_and_quantum_he.mjs: the C++ library's
// SDS ENC 1.0.3 post-quantum path (this build's backend, OpenSSL 3.5 by
// default), driven from the command line so the test can compare it byte for
// byte with flatc-wasm (Crypto++ + mlkem-native) and Go 1.26.
//
// Every argument and output is hex ("-" for empty); output is key=value
// lines. Commands:
//   backend
//   keygen  ALG SEED
//   encap   ALG PK RANDOM
//   decap   ALG SEED EPH CT
//   kdf     KDF IKM SALT INFO LENGTH
//   spans   SCHEMA_FILE BUFFER_FILE
//   seal    ALG KDF SYM PK RANDOM SCHEMA_FILE BUFFER_FILE RECORD NONCE_START
//           CONTEXT AAD OUT_FILE
//   open    ALG KDF SYM SEED EPH CT TAG SCHEMA_FILE BUFFER_FILE RECORD
//           NONCE_START CONTEXT AAD OUT_FILE
// ALG is the ENC KeyExchange ordinal (3, 4, 5), KDF the ENC KDF ordinal,
// SYM the ENC SymmetricAlgo ordinal (0 = format-3 AES-256-CTR, 1 = GCM).

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "flatbuffers/encryption.h"

using namespace flatbuffers;

namespace {

int Die(const std::string& message) {
  std::cerr << "error: " << message << std::endl;
  return 1;
}

std::vector<uint8_t> Hex(const std::string& text) {
  std::vector<uint8_t> out;
  if (text == "-") return out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(
        std::strtoul(text.substr(i, 2).c_str(), nullptr, 16)));
  }
  return out;
}

std::string ToHex(const uint8_t* data, size_t size) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < size; ++i) {
    s += digits[data[i] >> 4];
    s += digits[data[i] & 15];
  }
  return s;
}

std::string ToHex(const std::vector<uint8_t>& v) {
  return ToHex(v.data(), v.size());
}

bool ReadFile(const std::string& path, std::vector<uint8_t>* out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  out->assign(std::istreambuf_iterator<char>(f),
              std::istreambuf_iterator<char>());
  return true;
}

bool WriteFile(const std::string& path, const std::vector<uint8_t>& data) {
  std::ofstream f(path, std::ios::binary);
  f.write(reinterpret_cast<const char*>(data.data()),
          static_cast<std::streamsize>(data.size()));
  return static_cast<bool>(f);
}

KeyExchangeAlgorithm Alg(const char* s) {
  return static_cast<KeyExchangeAlgorithm>(std::atoi(s));
}

KeyDerivationFunction Kdf(const char* s) {
  return static_cast<KeyDerivationFunction>(std::atoi(s));
}

// The ENC session's buffer cipher, either direction.
int CipherFile(bool encrypt, int sym, const uint8_t* shared_secret,
               KeyDerivationFunction kdf, char** a, int first,
               std::vector<uint8_t>* tag) {
  // a[first..]: SCHEMA_FILE BUFFER_FILE RECORD NONCE_START CONTEXT AAD OUT
  std::vector<uint8_t> schema, buffer;
  if (!ReadFile(a[first], &schema)) return Die("cannot read schema");
  if (!ReadFile(a[first + 1], &buffer)) return Die("cannot read buffer");
  const uint32_t record =
      static_cast<uint32_t>(std::strtoul(a[first + 2], nullptr, 10));
  const std::vector<uint8_t> nonce_start = Hex(a[first + 3]);
  const std::vector<uint8_t> context = Hex(a[first + 4]);
  const std::vector<uint8_t> aad = Hex(a[first + 5]);
  uint8_t key[kEncryptionKeySize];
  if (!DeriveEncSessionKey(kdf, shared_secret, kMLKEMSharedSecretSize,
                           context.data(), context.size(), key)) {
    return Die("session key derivation failed");
  }
  EncryptionContext ctx(key, sizeof(key));
  EncryptionResult r;
  if (sym == 1) {
    if (nonce_start.size() != kAESGCMNonceSize) return Die("nonce start");
    if (encrypt) {
      tag->resize(kAESGCMTagSize);
      r = EncryptBufferAuthenticated(
          buffer.data(), buffer.size(), schema.data(), schema.size(), ctx,
          record, nonce_start.data(), aad.data(), aad.size(), tag->data());
    } else {
      if (tag->size() != kAESGCMTagSize) return Die("tag must be 16 bytes");
      r = DecryptBufferAuthenticated(
          buffer.data(), buffer.size(), schema.data(), schema.size(), ctx,
          record, nonce_start.data(), aad.data(), aad.size(), tag->data());
    }
  } else {
    r = encrypt ? EncryptBuffer(buffer.data(), buffer.size(), schema.data(),
                                schema.size(), ctx, record, kFieldEncryptionV3)
                : DecryptBuffer(buffer.data(), buffer.size(), schema.data(),
                                schema.size(), ctx, record, kFieldEncryptionV3);
  }
  if (!r.ok()) return Die(r.message);
  if (!WriteFile(a[first + 6], buffer)) return Die("cannot write output");
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) return Die("usage: see tests/pqc_interop_tool.cpp");
  const std::string cmd = argv[1];
  if (cmd == "backend") {
#if defined(FLATBUFFERS_USE_CRYPTOPP)
    std::cout << "backend=cryptopp+mlkem-native" << std::endl;
#elif defined(FLATBUFFERS_USE_OPENSSL)
    std::cout << "backend=openssl" << std::endl;
#else
    std::cout << "backend=fallback" << std::endl;
#endif
    return 0;
  }
  if (cmd == "keygen" && argc == 4) {
    const auto seed = Hex(argv[3]);
    const KeyPair kp =
        KemKeyPairFromSeed(Alg(argv[2]), seed.data(), seed.size());
    if (!kp.valid()) return Die("keygen failed");
    std::cout << "pk=" << ToHex(kp.public_key) << std::endl;
    return 0;
  }
  if (cmd == "encap" && argc == 5) {
    const auto pk = Hex(argv[3]);
    const auto random = Hex(argv[4]);
    KemEncapsulation enc;
    const auto r =
        KemEncapsulate(Alg(argv[2]), pk.data(), pk.size(), &enc,
                       random.empty() ? nullptr : random.data(), random.size());
    if (!r.ok()) return Die(r.message);
    std::cout << "ss=" << ToHex(enc.shared_secret)
              << "\neph=" << ToHex(enc.ephemeral_public_key)
              << "\nct=" << ToHex(enc.kem_ciphertext) << std::endl;
    return 0;
  }
  if (cmd == "decap" && argc == 6) {
    const auto seed = Hex(argv[3]);
    const auto eph = Hex(argv[4]);
    const auto ct = Hex(argv[5]);
    uint8_t ss[kMLKEMSharedSecretSize];
    const auto r =
        KemDecapsulate(Alg(argv[2]), seed.data(), seed.size(), eph.data(),
                       eph.size(), ct.data(), ct.size(), ss);
    if (!r.ok()) return Die(r.message);
    std::cout << "ss=" << ToHex(ss, sizeof(ss)) << std::endl;
    return 0;
  }
  if (cmd == "kdf" && argc == 7) {
    const auto ikm = Hex(argv[3]);
    const auto salt = Hex(argv[4]);
    const auto info = Hex(argv[5]);
    std::vector<uint8_t> okm(std::strtoul(argv[6], nullptr, 10));
    if (!DeriveKeyWithKDF(Kdf(argv[2]), ikm.data(), ikm.size(), salt.data(),
                          salt.size(), info.data(), info.size(), okm.data(),
                          okm.size())) {
      return Die("kdf failed");
    }
    std::cout << "okm=" << ToHex(okm) << std::endl;
    return 0;
  }
  if (cmd == "spans" && argc == 4) {
    std::vector<uint8_t> schema, buffer;
    if (!ReadFile(argv[2], &schema) || !ReadFile(argv[3], &buffer)) {
      return Die("cannot read input");
    }
    std::vector<std::pair<uint32_t, uint32_t>> spans;
    const auto r = GetEncryptedSpans(buffer.data(), buffer.size(),
                                     schema.data(), schema.size(), &spans);
    if (!r.ok()) return Die(r.message);
    std::cout << "spans=";
    for (size_t i = 0; i < spans.size(); ++i) {
      std::cout << (i ? "," : "") << spans[i].first << ":" << spans[i].second;
    }
    std::cout << std::endl;
    return 0;
  }
  if (cmd == "seal" && argc == 14) {
    const auto pk = Hex(argv[5]);
    const auto random = Hex(argv[6]);
    KemEncapsulation enc;
    const auto r =
        KemEncapsulate(Alg(argv[2]), pk.data(), pk.size(), &enc,
                       random.empty() ? nullptr : random.data(), random.size());
    if (!r.ok()) return Die(r.message);
    std::vector<uint8_t> tag;
    const int rc =
        CipherFile(true, std::atoi(argv[4]), enc.shared_secret.data(),
                   Kdf(argv[3]), argv, 7, &tag);
    if (rc) return rc;
    std::cout << "eph=" << ToHex(enc.ephemeral_public_key)
              << "\nct=" << ToHex(enc.kem_ciphertext) << "\ntag=" << ToHex(tag)
              << std::endl;
    return 0;
  }
  if (cmd == "open" && argc == 16) {
    const auto seed = Hex(argv[5]);
    const auto eph = Hex(argv[6]);
    const auto ct = Hex(argv[7]);
    std::vector<uint8_t> tag = Hex(argv[8]);
    uint8_t ss[kMLKEMSharedSecretSize];
    const auto r =
        KemDecapsulate(Alg(argv[2]), seed.data(), seed.size(), eph.data(),
                       eph.size(), ct.data(), ct.size(), ss);
    if (!r.ok()) return Die(r.message);
    return CipherFile(false, std::atoi(argv[4]), ss, Kdf(argv[3]), argv, 9,
                      &tag);
  }
  return Die("unknown command or wrong argument count: " + cmd);
}
