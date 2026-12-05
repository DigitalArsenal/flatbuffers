/*
 * Copyright 2024 Google Inc. All rights reserved.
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

// Emscripten-compatible C interface for FlatBuffers encryption
// This file provides EMSCRIPTEN_KEEPALIVE exports with wasm_crypto_* prefix
// for use in the flatc_wasm Emscripten module.
//
// Features:
// - AES-256-CTR symmetric encryption
// - HKDF-SHA256 key derivation
// - X25519 ECDH key exchange
// - secp256k1 ECDH key exchange (Bitcoin/Ethereum compatible)
// - P-256 ECDH key exchange (NIST)
// - P-384 ECDH key exchange (NIST, higher security)
// - Ed25519 signatures
// - ECDSA secp256k1 signatures (Bitcoin/Ethereum compatible)
// - ECDSA P-256 signatures (NIST)
// - ECDSA P-384 signatures (NIST, higher security)
// - Per-field key/IV derivation
// - Entropy injection
// - SDS ENC 1.0.3 post-quantum path: X25519+ML-KEM-768 (X-Wing combiner),
//   ML-KEM-768/1024 (FIPS 203, mlkem-native), AES-256-GCM, HKDF-SHA384,
//   SHAKE256, SHA3-256, authenticated field encryption

#include <emscripten.h>

#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "flatbuffers/encryption.h"

static const char* EMSCRIPTEN_CRYPTO_VERSION = "2.1.0";

extern "C" {

// =============================================================================
// Module Information
// =============================================================================

EMSCRIPTEN_KEEPALIVE
const char* wasm_crypto_get_version() {
  return EMSCRIPTEN_CRYPTO_VERSION;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_has_cryptopp() {
#ifdef FLATBUFFERS_USE_CRYPTOPP
  return 1;
#else
  return 0;
#endif
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_has_openssl() {
#ifdef FLATBUFFERS_USE_OPENSSL
  return 1;
#else
  return 0;
#endif
}

// =============================================================================
// Entropy Management
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_inject_entropy(const uint8_t* seed, uint32_t size) {
  if (!seed || size == 0) {
    return -1;
  }
  flatbuffers::InjectEntropy(seed, size);
  return 0;
}

// =============================================================================
// Memory Management
// =============================================================================

EMSCRIPTEN_KEEPALIVE
void* wasm_crypto_alloc(uint32_t size) {
  return calloc(1, size);
}

EMSCRIPTEN_KEEPALIVE
void wasm_crypto_dealloc(void* ptr) {
  free(ptr);
}

// Secure deallocation: zero memory before freeing (Task 27)
// Use for buffers that held key material
EMSCRIPTEN_KEEPALIVE
void wasm_crypto_dealloc_secure(void* ptr, uint32_t size) {
  if (ptr) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (uint32_t i = 0; i < size; i++) p[i] = 0;
    free(ptr);
  }
}

// =============================================================================
// Symmetric Encryption (AES-256-CTR)
// =============================================================================

EMSCRIPTEN_KEEPALIVE
void* wasm_crypto_encryption_create(const uint8_t* key, uint32_t key_size) {
  if (!key || key_size != flatbuffers::kEncryptionKeySize) {
    return nullptr;
  }

  auto* ctx = new (std::nothrow) flatbuffers::EncryptionContext(key, key_size);
  if (ctx && !ctx->IsValid()) {
    delete ctx;
    return nullptr;
  }
  return ctx;
}

EMSCRIPTEN_KEEPALIVE
void wasm_crypto_encryption_destroy(void* ctx) {
  if (ctx) {
    delete static_cast<flatbuffers::EncryptionContext*>(ctx);
  }
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_encrypt_bytes(const uint8_t* key, const uint8_t* iv,
                                   uint8_t* data, uint32_t size) {
  if (!key || !iv || !data || size == 0) {
    return -1;
  }
  flatbuffers::EncryptBytes(data, size, key, iv);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_decrypt_bytes(const uint8_t* key, const uint8_t* iv,
                                   uint8_t* data, uint32_t size) {
  return wasm_crypto_encrypt_bytes(key, iv, data, size);
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_derive_field_key(void* ctx, uint16_t field_id,
                                      uint8_t* out_key,
                                      uint32_t record_index) {
  if (!ctx || !out_key) {
    return -1;
  }
  auto* enc_ctx = static_cast<flatbuffers::EncryptionContext*>(ctx);
  enc_ctx->DeriveFieldKey(field_id, out_key, record_index);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_derive_field_iv(void* ctx, uint16_t field_id,
                                     uint8_t* out_iv,
                                     uint32_t record_index) {
  if (!ctx || !out_iv) {
    return -1;
  }
  auto* enc_ctx = static_cast<flatbuffers::EncryptionContext*>(ctx);
  enc_ctx->DeriveFieldIV(field_id, out_iv, record_index);
  return 0;
}

// =============================================================================
// Buffer Encryption (per-field, schema-driven)
// =============================================================================

// The reason the last buffer cipher call failed ("" after a success).
static std::string g_buffer_cipher_error;

static int32_t CipherBuffer(uint8_t* buffer, uint32_t buffer_size,
                            const uint8_t* schema, uint32_t schema_size,
                            void* ctx, uint32_t record_index, uint32_t version,
                            bool encrypt) {
  if (!buffer || !schema || !ctx) {
    g_buffer_cipher_error = "buffer, schema and context are required";
    return -1;
  }
  if (version > 0xFF) {
    g_buffer_cipher_error = "unknown field-encryption format";
    return -1;
  }
  auto* enc_ctx = static_cast<flatbuffers::EncryptionContext*>(ctx);
  const auto format = static_cast<uint8_t>(version);
  auto result =
      encrypt ? flatbuffers::EncryptBuffer(buffer, buffer_size, schema,
                                           schema_size, *enc_ctx, record_index,
                                           format)
              : flatbuffers::DecryptBuffer(buffer, buffer_size, schema,
                                           schema_size, *enc_ctx, record_index,
                                           format);
  g_buffer_cipher_error = result.message;
  return result.ok() ? 0 : -1;
}

// Format 3 (per-instance key streams), record 0.
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_encrypt_buffer(uint8_t* buffer, uint32_t buffer_size,
                                    const uint8_t* schema, uint32_t schema_size,
                                    void* ctx) {
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx, 0,
                      flatbuffers::kFieldEncryptionVersion, true);
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_decrypt_buffer(uint8_t* buffer, uint32_t buffer_size,
                                    const uint8_t* schema, uint32_t schema_size,
                                    void* ctx) {
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx, 0,
                      flatbuffers::kFieldEncryptionVersion, false);
}

// Any record index and format (EncryptionHeader.version: 3, or 2 to decrypt
// legacy data).
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_encrypt_buffer_ex(uint8_t* buffer, uint32_t buffer_size,
                                       const uint8_t* schema,
                                       uint32_t schema_size, void* ctx,
                                       uint32_t record_index,
                                       uint32_t version) {
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx,
                      record_index, version, true);
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_decrypt_buffer_ex(uint8_t* buffer, uint32_t buffer_size,
                                       const uint8_t* schema,
                                       uint32_t schema_size, void* ctx,
                                       uint32_t record_index,
                                       uint32_t version) {
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx,
                      record_index, version, false);
}

EMSCRIPTEN_KEEPALIVE
const char* wasm_crypto_buffer_cipher_error() {
  return g_buffer_cipher_error.c_str();
}

// Format-3 buffer key of one record (32 bytes).
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_derive_buffer_key(void* ctx, uint32_t record_index,
                                       uint8_t* out_key) {
  if (!ctx || !out_key) {
    return -1;
  }
  auto* enc_ctx = static_cast<flatbuffers::EncryptionContext*>(ctx);
  enc_ctx->DeriveBufferKey(record_index, out_key);
  return 0;
}

// =============================================================================
// Hash Functions
// =============================================================================

EMSCRIPTEN_KEEPALIVE
void wasm_crypto_sha256(const uint8_t* data, uint32_t data_size,
                         uint8_t* hash) {
  if (data && hash) {
    flatbuffers::Sha256Hash(data, data_size, hash);
  }
}

EMSCRIPTEN_KEEPALIVE
void wasm_crypto_hkdf(const uint8_t* ikm, uint32_t ikm_size,
                       const uint8_t* salt, uint32_t salt_size,
                       const uint8_t* info, uint32_t info_size,
                       uint8_t* okm, uint32_t okm_size) {
  if (ikm && okm && okm_size > 0) {
    flatbuffers::HKDF(ikm, ikm_size, salt, salt_size, info, info_size,
                       okm, okm_size);
  }
}

// =============================================================================
// X25519 Key Exchange
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_x25519_generate_keypair(uint8_t* private_key,
                                             uint8_t* public_key) {
  if (!private_key || !public_key) {
    return -1;
  }
  auto kp = flatbuffers::X25519GenerateKeyPair();
  if (!kp.valid()) {
    return -1;
  }
  memcpy(private_key, kp.private_key.data(),
         flatbuffers::kX25519PrivateKeySize);
  memcpy(public_key, kp.public_key.data(), flatbuffers::kX25519PublicKeySize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_x25519_shared_secret(const uint8_t* private_key,
                                          const uint8_t* public_key,
                                          uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) {
    return -1;
  }
  if (flatbuffers::X25519SharedSecret(private_key, public_key,
                                       shared_secret)) {
    return 0;
  }
  return -1;
}

// =============================================================================
// secp256k1 Key Exchange and Signatures
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_secp256k1_generate_keypair(uint8_t* private_key,
                                                uint8_t* public_key) {
  if (!private_key || !public_key) {
    return -1;
  }
  auto kp = flatbuffers::Secp256k1GenerateKeyPair();
  if (!kp.valid()) {
    return -1;
  }
  memcpy(private_key, kp.private_key.data(),
         flatbuffers::kSecp256k1PrivateKeySize);
  memcpy(public_key, kp.public_key.data(),
         flatbuffers::kSecp256k1PublicKeySize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_secp256k1_shared_secret(const uint8_t* private_key,
                                             const uint8_t* public_key,
                                             uint32_t public_key_size,
                                             uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) {
    return -1;
  }
  if (flatbuffers::Secp256k1SharedSecret(private_key, public_key,
                                          public_key_size, shared_secret)) {
    return 0;
  }
  return -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_secp256k1_sign(const uint8_t* private_key,
                                    const uint8_t* data, uint32_t data_size,
                                    uint8_t* signature,
                                    uint32_t* signature_size) {
  if (!private_key || !data || !signature || !signature_size) {
    return -1;
  }
  auto sig = flatbuffers::Secp256k1Sign(private_key, data, data_size);
  if (!sig.valid()) {
    return -1;
  }
  *signature_size = static_cast<uint32_t>(sig.data.size());
  memcpy(signature, sig.data.data(), sig.data.size());
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_secp256k1_verify(const uint8_t* public_key,
                                      uint32_t public_key_size,
                                      const uint8_t* data, uint32_t data_size,
                                      const uint8_t* signature,
                                      uint32_t signature_size) {
  if (!public_key || !data || !signature) {
    return -1;
  }
  if (flatbuffers::Secp256k1Verify(public_key, public_key_size, data,
                                    data_size, signature, signature_size)) {
    return 0;
  }
  return -1;
}

// =============================================================================
// P-256 Key Exchange and Signatures (NIST)
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p256_generate_keypair(uint8_t* private_key,
                                           uint8_t* public_key) {
  if (!private_key || !public_key) {
    return -1;
  }
  auto kp = flatbuffers::P256GenerateKeyPair();
  if (!kp.valid()) {
    return -1;
  }
  memcpy(private_key, kp.private_key.data(), flatbuffers::kP256PrivateKeySize);
  memcpy(public_key, kp.public_key.data(), flatbuffers::kP256PublicKeySize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p256_shared_secret(const uint8_t* private_key,
                                        const uint8_t* public_key,
                                        uint32_t public_key_size,
                                        uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) {
    return -1;
  }
  if (flatbuffers::P256SharedSecret(private_key, public_key, public_key_size,
                                     shared_secret)) {
    return 0;
  }
  return -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p256_sign(const uint8_t* private_key,
                               const uint8_t* data, uint32_t data_size,
                               uint8_t* signature, uint32_t* signature_size) {
  if (!private_key || !data || !signature || !signature_size) {
    return -1;
  }
  auto sig = flatbuffers::P256Sign(private_key, data, data_size);
  if (!sig.valid()) {
    return -1;
  }
  *signature_size = static_cast<uint32_t>(sig.data.size());
  memcpy(signature, sig.data.data(), sig.data.size());
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p256_verify(const uint8_t* public_key,
                                 uint32_t public_key_size,
                                 const uint8_t* data, uint32_t data_size,
                                 const uint8_t* signature,
                                 uint32_t signature_size) {
  if (!public_key || !data || !signature) {
    return -1;
  }
  if (flatbuffers::P256Verify(public_key, public_key_size, data, data_size,
                               signature, signature_size)) {
    return 0;
  }
  return -1;
}

// =============================================================================
// P-384 Key Exchange and Signatures (NIST)
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p384_generate_keypair(uint8_t* private_key,
                                           uint8_t* public_key) {
  if (!private_key || !public_key) {
    return -1;
  }
  auto kp = flatbuffers::P384GenerateKeyPair();
  if (!kp.valid()) {
    return -1;
  }
  memcpy(private_key, kp.private_key.data(), flatbuffers::kP384PrivateKeySize);
  memcpy(public_key, kp.public_key.data(), flatbuffers::kP384PublicKeySize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p384_shared_secret(const uint8_t* private_key,
                                        const uint8_t* public_key,
                                        uint32_t public_key_size,
                                        uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) {
    return -1;
  }
  if (flatbuffers::P384SharedSecret(private_key, public_key, public_key_size,
                                     shared_secret)) {
    return 0;
  }
  return -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p384_sign(const uint8_t* private_key,
                               const uint8_t* data, uint32_t data_size,
                               uint8_t* signature, uint32_t* signature_size) {
  if (!private_key || !data || !signature || !signature_size) {
    return -1;
  }
  auto sig = flatbuffers::P384Sign(private_key, data, data_size);
  if (!sig.valid()) {
    return -1;
  }
  *signature_size = static_cast<uint32_t>(sig.data.size());
  memcpy(signature, sig.data.data(), sig.data.size());
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_p384_verify(const uint8_t* public_key,
                                 uint32_t public_key_size,
                                 const uint8_t* data, uint32_t data_size,
                                 const uint8_t* signature,
                                 uint32_t signature_size) {
  if (!public_key || !data || !signature) {
    return -1;
  }
  if (flatbuffers::P384Verify(public_key, public_key_size, data, data_size,
                               signature, signature_size)) {
    return 0;
  }
  return -1;
}

// =============================================================================
// Ed25519 Signatures
// =============================================================================

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_ed25519_generate_keypair(uint8_t* private_key,
                                              uint8_t* public_key) {
  if (!private_key || !public_key) {
    return -1;
  }
  auto kp = flatbuffers::GenerateSigningKeyPair(
      flatbuffers::SignatureAlgorithm::Ed25519);
  if (!kp.valid()) {
    return -1;
  }
  memcpy(private_key, kp.private_key.data(),
         flatbuffers::kEd25519PrivateKeySize);
  memcpy(public_key, kp.public_key.data(), flatbuffers::kEd25519PublicKeySize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_ed25519_sign(const uint8_t* private_key,
                                  const uint8_t* data, uint32_t data_size,
                                  uint8_t* signature) {
  if (!private_key || !data || !signature) {
    return -1;
  }
  auto sig = flatbuffers::Ed25519Sign(private_key, data, data_size);
  if (!sig.valid()) {
    return -1;
  }
  memcpy(signature, sig.data.data(), flatbuffers::kEd25519SignatureSize);
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_ed25519_verify(const uint8_t* public_key,
                                    const uint8_t* data, uint32_t data_size,
                                    const uint8_t* signature) {
  if (!public_key || !data || !signature) {
    return -1;
  }
  if (flatbuffers::Ed25519Verify(public_key, data, data_size, signature)) {
    return 0;
  }
  return -1;
}

// =============================================================================
// Key Derivation Utilities
// =============================================================================

EMSCRIPTEN_KEEPALIVE
void wasm_crypto_derive_symmetric_key(const uint8_t* shared_secret,
                                       const uint8_t* context,
                                       uint32_t context_size, uint8_t* key,
                                       const uint8_t* salt,
                                       uint32_t salt_size) {
  if (shared_secret && key) {
    flatbuffers::DeriveSymmetricKey(shared_secret, 32, context, context_size,
                                     key, salt, salt_size);
  }
}

// =============================================================================
// SDS ENC 1.0.3 post-quantum path
// =============================================================================

// The reason the last KEM / authenticated-buffer call failed.
static std::string g_kem_error;

static int32_t KemStatus(const flatbuffers::EncryptionResult& r) {
  g_kem_error = r.message;
  return r.ok() ? 0 : -1;
}

static flatbuffers::KeyExchangeAlgorithm KemAlg(uint32_t alg) {
  return static_cast<flatbuffers::KeyExchangeAlgorithm>(alg);
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_has_pqc() { return 1; }

EMSCRIPTEN_KEEPALIVE
const char* wasm_crypto_kem_error() { return g_kem_error.c_str(); }

// out[0..3] = private key (seed), public key, KEM ciphertext and
// encapsulation-randomness sizes; -1 if alg is not a KEM.
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kem_sizes(uint32_t alg, uint32_t* out) {
  const auto a = KemAlg(alg);
  if (!out || !flatbuffers::IsKemAlgorithm(a)) return -1;
  out[0] = static_cast<uint32_t>(flatbuffers::KemPrivateKeySize(a));
  out[1] = static_cast<uint32_t>(flatbuffers::KemPublicKeySize(a));
  out[2] = static_cast<uint32_t>(flatbuffers::KemCiphertextSize(a));
  out[3] = static_cast<uint32_t>(flatbuffers::KemEncapsulationRandomSize(a));
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kem_keypair_from_seed(uint32_t alg, const uint8_t* seed,
                                          uint32_t seed_size,
                                          uint8_t* public_key) {
  if (!public_key) return -1;
  const auto kp = flatbuffers::KemKeyPairFromSeed(KemAlg(alg), seed, seed_size);
  if (!kp.valid()) {
    g_kem_error = "KEM key generation failed";
    return -1;
  }
  memcpy(public_key, kp.public_key.data(), kp.public_key.size());
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kem_generate_keypair(uint32_t alg, uint8_t* private_key,
                                         uint8_t* public_key) {
  if (!private_key || !public_key) return -1;
  auto kp = flatbuffers::KemGenerateKeyPair(KemAlg(alg));
  if (!kp.valid()) {
    g_kem_error = "KEM key generation failed";
    return -1;
  }
  memcpy(private_key, kp.private_key.data(), kp.private_key.size());
  memcpy(public_key, kp.public_key.data(), kp.public_key.size());
  memset(kp.private_key.data(), 0, kp.private_key.size());
  return 0;
}

// randomness may be null (CSPRNG). Writes the 32-byte shared secret, the
// ephemeral public key (32 bytes for X25519_MLKEM768, nothing otherwise) and
// the KEM ciphertext.
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kem_encapsulate(
    uint32_t alg, const uint8_t* public_key, uint32_t public_key_size,
    const uint8_t* randomness, uint32_t randomness_size, uint8_t* shared_secret,
    uint8_t* ephemeral_public_key, uint8_t* kem_ciphertext) {
  if (!shared_secret || !kem_ciphertext) return -1;
  flatbuffers::KemEncapsulation enc;
  const auto r =
      flatbuffers::KemEncapsulate(KemAlg(alg), public_key, public_key_size,
                                  &enc, randomness, randomness_size);
  if (KemStatus(r) != 0) return -1;
  memcpy(shared_secret, enc.shared_secret.data(), enc.shared_secret.size());
  if (!enc.ephemeral_public_key.empty()) {
    if (!ephemeral_public_key) return -1;
    memcpy(ephemeral_public_key, enc.ephemeral_public_key.data(),
           enc.ephemeral_public_key.size());
  }
  memcpy(kem_ciphertext, enc.kem_ciphertext.data(), enc.kem_ciphertext.size());
  memset(enc.shared_secret.data(), 0, enc.shared_secret.size());
  return 0;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kem_decapsulate(uint32_t alg, const uint8_t* private_key,
                                    uint32_t private_key_size,
                                    const uint8_t* ephemeral_public_key,
                                    uint32_t ephemeral_public_key_size,
                                    const uint8_t* kem_ciphertext,
                                    uint32_t kem_ciphertext_size,
                                    uint8_t* shared_secret) {
  return KemStatus(flatbuffers::KemDecapsulate(
      KemAlg(alg), private_key, private_key_size, ephemeral_public_key,
      ephemeral_public_key_size, kem_ciphertext, kem_ciphertext_size,
      shared_secret));
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_sha3_256(const uint8_t* data, uint32_t size,
                             uint8_t* hash) {
  return flatbuffers::Sha3_256Hash(data, size, hash) ? 0 : -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_shake256(const uint8_t* data, uint32_t size, uint8_t* out,
                             uint32_t out_size) {
  return flatbuffers::Shake256(data, size, out, out_size) ? 0 : -1;
}

// kdf: ENC KDF ordinal (0 HKDF-SHA256, 1 HKDF-SHA384, 2 SHAKE256).
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_kdf(uint32_t kdf, const uint8_t* ikm, uint32_t ikm_size,
                        const uint8_t* salt, uint32_t salt_size,
                        const uint8_t* info, uint32_t info_size, uint8_t* okm,
                        uint32_t okm_size) {
  if (kdf > 2) return -1;
  return flatbuffers::DeriveKeyWithKDF(
             static_cast<flatbuffers::KeyDerivationFunction>(kdf), ikm,
             ikm_size, salt, salt_size, info, info_size, okm, okm_size)
             ? 0
             : -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_aes_gcm_encrypt(const uint8_t* key, const uint8_t* nonce,
                                    const uint8_t* aad, uint32_t aad_size,
                                    uint8_t* data, uint32_t size,
                                    uint8_t* tag) {
  return flatbuffers::AesGcmEncrypt(key, nonce, aad, aad_size, data, size, tag)
             ? 0
             : -1;
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_aes_gcm_decrypt(const uint8_t* key, const uint8_t* nonce,
                                    const uint8_t* aad, uint32_t aad_size,
                                    uint8_t* data, uint32_t size,
                                    const uint8_t* tag) {
  return flatbuffers::AesGcmDecrypt(key, nonce, aad, aad_size, data, size, tag)
             ? 0
             : -1;
}

// Authenticated field encryption (encryption.h EncryptBufferAuthenticated)
// with the context created by wasm_crypto_encryption_create.
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_encrypt_buffer_gcm(uint8_t* buffer, uint32_t buffer_size,
                                       const uint8_t* schema,
                                       uint32_t schema_size, void* ctx,
                                       uint32_t record_index,
                                       const uint8_t* nonce_start,
                                       const uint8_t* aad, uint32_t aad_size,
                                       uint8_t* tag) {
  if (!ctx) return -1;
  return KemStatus(flatbuffers::EncryptBufferAuthenticated(
      buffer, buffer_size, schema, schema_size,
      *static_cast<flatbuffers::EncryptionContext*>(ctx), record_index,
      nonce_start, aad, aad_size, tag));
}

EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_decrypt_buffer_gcm(uint8_t* buffer, uint32_t buffer_size,
                                       const uint8_t* schema,
                                       uint32_t schema_size, void* ctx,
                                       uint32_t record_index,
                                       const uint8_t* nonce_start,
                                       const uint8_t* aad, uint32_t aad_size,
                                       const uint8_t* tag) {
  if (!ctx) return -1;
  return KemStatus(flatbuffers::DecryptBufferAuthenticated(
      buffer, buffer_size, schema, schema_size,
      *static_cast<flatbuffers::EncryptionContext*>(ctx), record_index,
      nonce_start, aad, aad_size, tag));
}

// Writes up to max (offset, length) pairs; returns the span count, -1 on
// error.
EMSCRIPTEN_KEEPALIVE
int32_t wasm_crypto_encrypted_spans(const uint8_t* buffer, uint32_t buffer_size,
                                    const uint8_t* schema, uint32_t schema_size,
                                    uint32_t* out, uint32_t max) {
  std::vector<std::pair<uint32_t, uint32_t>> spans;
  if (KemStatus(flatbuffers::GetEncryptedSpans(buffer, buffer_size, schema,
                                               schema_size, &spans)) != 0) {
    return -1;
  }
  for (size_t i = 0; out && i < spans.size() && i < max; ++i) {
    out[2 * i] = spans[i].first;
    out[2 * i + 1] = spans[i].second;
  }
  return static_cast<int32_t>(spans.size());
}

}  // extern "C"
