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

#ifndef FLATBUFFERS_ENCRYPTION_H_
#define FLATBUFFERS_ENCRYPTION_H_

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "flatbuffers/flatbuffers.h"
#include "flatbuffers/reflection.h"

namespace flatbuffers {

// =============================================================================
// Constants
// =============================================================================

// Key size for AES-256
constexpr size_t kEncryptionKeySize = 32;

// IV/Nonce size for AES-CTR
constexpr size_t kEncryptionIVSize = 16;

// X25519/Ed25519 key sizes
constexpr size_t kX25519PrivateKeySize = 32;
constexpr size_t kX25519PublicKeySize = 32;
constexpr size_t kX25519SharedSecretSize = 32;

// Ed25519 signature sizes
constexpr size_t kEd25519PrivateKeySize = 64;  // seed + public key
constexpr size_t kEd25519PublicKeySize = 32;
constexpr size_t kEd25519SignatureSize = 64;

// Buffer field-encryption formats: the value of EncryptionHeader.version, and
// the `version` argument of EncryptBuffer/DecryptBuffer.
//
// 2 (legacy): every instance of field id F is AES-256-CTR encrypted with
//   DeriveFieldKey/DeriveFieldIV(F, record 0), whatever table it is in. Two
//   instances of F in one buffer (nested tables) share a key stream, so the
//   XOR of their ciphertexts is the XOR of their plaintexts. Only the root
//   table and its table-typed fields are walked. Use it to decrypt existing
//   data only.
// 3: each record gets a buffer key
//     K = HKDF-SHA256(key, no salt, "flatbuffers-buffer-v3" || BE32(record_index))
//   and each encrypted instance is AES-256-CTR encrypted with K and the IV
//     BE32(position) || 12 zero bytes,
//   where position is the offset of the instance's first encrypted byte from
//   the start of the buffer. Positions are distinct and a FlatBuffer is
//   smaller than 2^32 bytes, so no two instances share a counter block: every
//   instance has its own key stream. Nested tables, vectors of tables and
//   unions are walked, and an (encrypted) field the format cannot encrypt is
//   refused with kUnsupportedType. (key, record_index) must be unique per
//   buffer.
constexpr uint8_t kFieldEncryptionV2 = 2;
constexpr uint8_t kFieldEncryptionV3 = 3;
constexpr uint8_t kFieldEncryptionVersion = kFieldEncryptionV3;

// secp256k1/P-256 key sizes
constexpr size_t kSecp256k1PrivateKeySize = 32;
constexpr size_t kSecp256k1PublicKeySize = 33;   // compressed
constexpr size_t kSecp256k1SignatureSize = 64;   // r + s

constexpr size_t kP256PrivateKeySize = 32;
constexpr size_t kP256PublicKeySize = 33;        // compressed
constexpr size_t kP256SignatureSize = 64;        // r + s

constexpr size_t kP384PrivateKeySize = 48;
constexpr size_t kP384PublicKeySize = 49;        // compressed
constexpr size_t kP384SignatureSize = 96;        // r + s

// Post-quantum key encapsulation (FIPS 203 ML-KEM) and the hybrid
// X25519 + ML-KEM-768 exchange (SDS ENC 1.0.3, KeyExchange 3..5).
//
// Private keys are seeds:
//   MLKEM768 / MLKEM1024: the 64-byte FIPS 203 seed d || z (Go's
//     mlkem.NewDecapsulationKey768/1024 and OpenSSL's ML-KEM "seed" use the
//     same bytes).
//   X25519_MLKEM768: the 32-byte X-Wing seed of Go 1.26
//     crypto/hpke.MLKEM768X25519().NewPrivateKey: SHAKE256(seed) yields the
//     ML-KEM-768 seed d || z (64 bytes), then the X25519 private key (32).
// Public keys:
//   MLKEM768: 1184 bytes; MLKEM1024: 1568 bytes.
//   X25519_MLKEM768: X25519 (32) || ML-KEM-768 (1184) = 1216 bytes. (Go's
//     hpke encoding is the reverse, ML-KEM-768 || X25519.)
// Encapsulation (ENC fields):
//   EPHEMERAL_PUBLIC_KEY: the 32-byte X25519 ephemeral public key for
//     X25519_MLKEM768, an empty vector for MLKEM768 / MLKEM1024.
//   KEM_CIPHERTEXT: 1088 bytes (ML-KEM-768) or 1568 bytes (ML-KEM-1024).
// The X25519_MLKEM768 shared secret is X-Wing's (Go 1.26 crypto/hpke):
//   SHA3-256(ss_MLKEM768 || ss_X25519 || ct_X25519 || pk_X25519 || "\\.//^\\")
// with the 6-byte label 5c 2e 2f 2f 5e 5c.
constexpr size_t kMLKEMSeedSize = 64;
constexpr size_t kMLKEMSharedSecretSize = 32;
constexpr size_t kMLKEMEncapsulationRandomSize = 32;
constexpr size_t kMLKEM768PublicKeySize = 1184;
constexpr size_t kMLKEM768CiphertextSize = 1088;
constexpr size_t kMLKEM1024PublicKeySize = 1568;
constexpr size_t kMLKEM1024CiphertextSize = 1568;
constexpr size_t kX25519MLKEM768SeedSize = 32;
constexpr size_t kX25519MLKEM768PublicKeySize =
    kX25519PublicKeySize + kMLKEM768PublicKeySize;  // 1216
// Hybrid encapsulation randomness: ML-KEM m (32) || X25519 ephemeral key (32)
constexpr size_t kX25519MLKEM768EncapsulationRandomSize = 64;
constexpr uint8_t kXWingLabel[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

// AES-256-GCM (NIST SP 800-38D)
constexpr size_t kAESGCMNonceSize = 12;
constexpr size_t kAESGCMTagSize = 16;

// Hash sizes
constexpr size_t kSha3_256Size = 32;
constexpr size_t kSha384Size = 48;

// =============================================================================
// Error handling
// =============================================================================

/**
 * Error codes for encryption operations
 */
enum class EncryptionError {
  kSuccess = 0,
  kInvalidKey,
  kInvalidBuffer,
  kInvalidSchema,
  kFieldNotFound,
  kUnsupportedType,
  kCryptoError,
  kSignatureInvalid,
  kKeyGenerationFailed,
};

/**
 * Result of an encryption operation
 */
struct EncryptionResult {
  EncryptionError error;
  std::string message;

  bool ok() const { return error == EncryptionError::kSuccess; }

  static EncryptionResult Success() {
    return {EncryptionError::kSuccess, ""};
  }

  static EncryptionResult Error(EncryptionError err, const std::string& msg) {
    return {err, msg};
  }
};

// =============================================================================
// Key types
// =============================================================================

/**
 * Supported key exchange algorithms. Ordinals 0-5 are the SDS ENC 1.0.3
 * KeyExchange wire values; P384 is not in ENC and takes the next free value.
 */
enum class KeyExchangeAlgorithm {
  X25519 = 0,           // Curve25519 ECDH (RFC 7748)
  Secp256k1 = 1,        // Bitcoin/Ethereum curve ECDH
  P256 = 2,             // NIST P-256/secp256r1 ECDH
  X25519_MLKEM768 = 3,  // Hybrid X25519 + ML-KEM-768 (X-Wing combiner)
  MLKEM768 = 4,         // FIPS 203 ML-KEM-768 (NIST level 3)
  MLKEM1024 = 5,        // FIPS 203 ML-KEM-1024 (NIST level 5)
  P384 = 6,             // NIST P-384/secp384r1 ECDH
};

/**
 * Symmetric algorithms (SDS ENC 1.0.3 SymmetricAlgo wire values).
 */
enum class SymmetricAlgorithm : uint8_t {
  AES_256_CTR = 0,  // size-preserving, unauthenticated
  AES_256_GCM = 1,  // authenticated; 16-byte tag in ENC.AUTH_TAG
};

/**
 * Key derivation functions (SDS ENC 1.0.3 KDF wire values).
 */
enum class KeyDerivationFunction : uint8_t {
  HKDF_SHA256 = 0,  // RFC 5869 over SHA-256
  HKDF_SHA384 = 1,  // RFC 5869 over SHA-384
  SHAKE256 = 2,     // FIPS 202 XOF, see DeriveKeyWithKDF
};

/**
 * Supported signature algorithms
 */
enum class SignatureAlgorithm {
  Ed25519 = 0,         // EdDSA with Curve25519
  Secp256k1_ECDSA = 1, // ECDSA with secp256k1 (Bitcoin/Ethereum)
  P256_ECDSA = 2,      // ECDSA with P-256 (NIST)
  P384_ECDSA = 3,      // ECDSA with P-384 (NIST)
};

/**
 * Generic key pair structure
 */
struct KeyPair {
  std::vector<uint8_t> private_key;
  std::vector<uint8_t> public_key;

  bool valid() const { return !private_key.empty() && !public_key.empty(); }
};

/**
 * Digital signature
 */
struct Signature {
  std::vector<uint8_t> data;
  SignatureAlgorithm algorithm;

  bool valid() const { return !data.empty(); }
};

// =============================================================================
// Encryption Context (symmetric encryption)
// =============================================================================

/**
 * Encryption context holding the key and derived values
 */
class EncryptionContext {
 public:
  /**
   * Create an encryption context with a 256-bit key
   * @param key 32-byte encryption key
   * @param key_size Must be kEncryptionKeySize (32)
   */
  explicit EncryptionContext(const uint8_t* key, size_t key_size);

  /**
   * Create an encryption context from a key vector
   */
  explicit EncryptionContext(const std::vector<uint8_t>& key);

  /**
   * Create an encryption context from a hex string key
   */
  static EncryptionContext FromHex(const std::string& hex_key);

  ~EncryptionContext();

  // Move constructor and assignment
  EncryptionContext(EncryptionContext&& other) noexcept;
  EncryptionContext& operator=(EncryptionContext&& other) noexcept;

  /**
   * Check if the context is valid
   */
  bool IsValid() const { return valid_; }

  /**
   * Derive a field-specific key using HKDF
   * @param field_id The field's ID from the schema
   * @param out_key Output buffer for the derived key (32 bytes)
   * @param record_index Per-record index for unique derivation (default 0)
   */
  void DeriveFieldKey(uint16_t field_id, uint8_t* out_key,
                      uint32_t record_index = 0) const;

  /**
   * Derive a field-specific IV using HKDF
   * @param field_id The field's ID from the schema
   * @param out_iv Output buffer for the derived IV (16 bytes)
   * @param record_index Per-record index for unique derivation (default 0)
   */
  void DeriveFieldIV(uint16_t field_id, uint8_t* out_iv,
                     uint32_t record_index = 0) const;

  /**
   * Derive the format-3 buffer key of one record:
   * HKDF-SHA256(key, no salt, "flatbuffers-buffer-v3" || BE32(record_index)).
   * @param record_index The record's index; unique per buffer under this key
   * @param out_key Output buffer for the derived key (32 bytes)
   */
  void DeriveBufferKey(uint32_t record_index, uint8_t* out_key) const;

  /**
   * Get the raw key (for internal use)
   */
  const uint8_t* GetKey() const { return key_; }

 private:
  uint8_t key_[kEncryptionKeySize];
  bool valid_;

  // Disable copy
  EncryptionContext(const EncryptionContext&) = delete;
  EncryptionContext& operator=(const EncryptionContext&) = delete;
};

// =============================================================================
// Symmetric Encryption (AES-256-CTR)
// =============================================================================

/**
 * Encrypt a FlatBuffer in-place using field annotations
 *
 * Fields marked with the (encrypted) attribute in the schema will be
 * encrypted. The buffer structure remains valid after encryption.
 *
 * @param buffer Pointer to the FlatBuffer data (modified in-place), without a
 *        size prefix
 * @param buffer_size Size of the buffer
 * @param schema Compiled binary schema (.bfbs) with encrypted field markers
 *        (serialize it with binary_schema_builtins / --bfbs-builtins, or the
 *        markers are dropped and nothing is encrypted)
 * @param schema_size Size of the schema
 * @param ctx Encryption context with the key
 * @param record_index The record's index (format 3): unique per buffer under
 *        this key. Format 2 has no record index and needs 0.
 * @param version kFieldEncryptionV3 (the default) or kFieldEncryptionV2
 * @return Result indicating success or error
 */
EncryptionResult EncryptBuffer(
    uint8_t* buffer,
    size_t buffer_size,
    const uint8_t* schema,
    size_t schema_size,
    const EncryptionContext& ctx,
    uint32_t record_index = 0,
    uint8_t version = kFieldEncryptionVersion);

/**
 * Decrypt a FlatBuffer in-place. Pass the record_index and version it was
 * encrypted with (EncryptionHeader.version).
 */
EncryptionResult DecryptBuffer(
    uint8_t* buffer,
    size_t buffer_size,
    const uint8_t* schema,
    size_t schema_size,
    const EncryptionContext& ctx,
    uint32_t record_index = 0,
    uint8_t version = kFieldEncryptionVersion);

/**
 * Format-3 IV of the encrypted instance whose first byte is at `position` in
 * the buffer: BE32(position) followed by 12 zero bytes.
 */
void FieldInstanceIV(uint32_t position, uint8_t* out_iv);

/**
 * Encrypt specific bytes using AES-CTR
 *
 * This is a low-level function for encrypting arbitrary data.
 * XOR-based, so encrypt and decrypt are the same operation.
 *
 * @param data Data to encrypt (modified in-place)
 * @param size Size of data
 * @param key 32-byte key
 * @param iv 16-byte IV/nonce
 */
void EncryptBytes(uint8_t* data, size_t size,
                  const uint8_t* key, const uint8_t* iv);

/**
 * Decrypt specific bytes using AES-CTR
 * Same as EncryptBytes (AES-CTR is symmetric)
 */
inline void DecryptBytes(uint8_t* data, size_t size,
                         const uint8_t* key, const uint8_t* iv) {
  EncryptBytes(data, size, key, iv);
}

/**
 * Encrypt a single scalar value
 * @param record_index Per-record index for unique key/IV derivation (default 0)
 */
void EncryptScalar(uint8_t* value, size_t size,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index = 0);

/**
 * Decrypt a single scalar value (AES-CTR is symmetric)
 */
inline void DecryptScalar(uint8_t* value, size_t size,
                          const EncryptionContext& ctx, uint16_t field_id,
                          uint32_t record_index = 0) {
  EncryptScalar(value, size, ctx, field_id, record_index);
}

/**
 * Encrypt a string value (the content, not the length prefix)
 * @param record_index Per-record index for unique key/IV derivation (default 0)
 */
void EncryptString(uint8_t* str, size_t length,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index = 0);

/**
 * Decrypt a string value (AES-CTR is symmetric)
 */
inline void DecryptString(uint8_t* str, size_t length,
                          const EncryptionContext& ctx, uint16_t field_id,
                          uint32_t record_index = 0) {
  EncryptString(str, length, ctx, field_id, record_index);
}

/**
 * Encrypt a vector of scalars
 * @param record_index Per-record index for unique key/IV derivation (default 0)
 */
void EncryptVector(uint8_t* data, size_t element_size, size_t count,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index = 0);

/**
 * Compute HMAC-SHA256 over a buffer for authentication (Task 23).
 * @param buffer The FlatBuffer data
 * @param buffer_size Size of buffer
 * @param ctx Encryption context (MAC key is derived from it)
 * @param out_mac Output buffer for 32-byte MAC
 */
void ComputeBufferMAC(const uint8_t* buffer, size_t buffer_size,
                      const EncryptionContext& ctx, uint8_t* out_mac);

/**
 * Verify HMAC-SHA256 over a buffer (Task 23).
 * @returns true if MAC is valid
 */
bool VerifyBufferMAC(const uint8_t* buffer, size_t buffer_size,
                     const EncryptionContext& ctx, const uint8_t* mac);

// =============================================================================
// Key Exchange (ECDH)
// =============================================================================

/**
 * Generate a key pair for the specified algorithm
 *
 * @param algorithm The key exchange algorithm
 * @return KeyPair with private and public keys, or empty on error
 */
KeyPair GenerateKeyPair(KeyExchangeAlgorithm algorithm);

/**
 * Generate X25519 key pair
 */
KeyPair X25519GenerateKeyPair();

/**
 * Generate secp256k1 key pair
 */
KeyPair Secp256k1GenerateKeyPair();

/**
 * Generate P-256 key pair
 */
KeyPair P256GenerateKeyPair();

/**
 * Generate P-384 key pair
 */
KeyPair P384GenerateKeyPair();

/**
 * Compute shared secret using ECDH
 *
 * @param algorithm The key exchange algorithm
 * @param private_key Our private key
 * @param public_key Their public key
 * @param shared_secret Output buffer for shared secret (32 bytes)
 * @return true on success
 */
bool ComputeSharedSecret(
    KeyExchangeAlgorithm algorithm,
    const uint8_t* private_key, size_t private_key_size,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret);

/**
 * X25519 ECDH key exchange
 */
bool X25519SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key,
    uint8_t* shared_secret);

/**
 * secp256k1 ECDH key exchange
 */
bool Secp256k1SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret);

/**
 * P-256 ECDH key exchange
 */
bool P256SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret);

/**
 * P-384 ECDH key exchange
 */
bool P384SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret);

// =============================================================================
// Post-quantum key encapsulation (ML-KEM, X25519 + ML-KEM-768)
// =============================================================================

/**
 * Output of a KEM encapsulation, in SDS ENC 1.0.3 terms.
 */
struct KemEncapsulation {
  std::vector<uint8_t> shared_secret;         // 32 bytes
  std::vector<uint8_t> ephemeral_public_key;  // ENC.EPHEMERAL_PUBLIC_KEY
  std::vector<uint8_t> kem_ciphertext;        // ENC.KEM_CIPHERTEXT
};

/** True for X25519_MLKEM768, MLKEM768 and MLKEM1024. */
bool IsKemAlgorithm(KeyExchangeAlgorithm algorithm);

/** Private-key (seed), public-key and KEM-ciphertext sizes; 0 if not a KEM. */
size_t KemPrivateKeySize(KeyExchangeAlgorithm algorithm);
size_t KemPublicKeySize(KeyExchangeAlgorithm algorithm);
size_t KemCiphertextSize(KeyExchangeAlgorithm algorithm);
/** Size of the explicit randomness KemEncapsulate accepts (32 or 64). */
size_t KemEncapsulationRandomSize(KeyExchangeAlgorithm algorithm);

/**
 * Key pair from a seed (see the size comments above). Deterministic: equal
 * to Go 1.26's mlkem.NewDecapsulationKey768/1024(seed) and, for
 * X25519_MLKEM768, to hpke.MLKEM768X25519().NewPrivateKey(seed). The
 * private_key of the result is the seed. Empty on error.
 */
KeyPair KemKeyPairFromSeed(KeyExchangeAlgorithm algorithm, const uint8_t* seed,
                           size_t seed_size);

/** Key pair from a fresh CSPRNG seed. */
KeyPair KemGenerateKeyPair(KeyExchangeAlgorithm algorithm);

/**
 * Encapsulate a shared secret to a recipient public key.
 * @param randomness nullptr to draw from the CSPRNG; otherwise
 *        KemEncapsulationRandomSize(algorithm) bytes: the ML-KEM message m
 *        (32), followed for X25519_MLKEM768 by the X25519 ephemeral private
 *        key (32). For known-answer tests only.
 */
EncryptionResult KemEncapsulate(KeyExchangeAlgorithm algorithm,
                                const uint8_t* recipient_public_key,
                                size_t recipient_public_key_size,
                                KemEncapsulation* out,
                                const uint8_t* randomness = nullptr,
                                size_t randomness_size = 0);

/**
 * Decapsulate: recover the 32-byte shared secret from the ENC fields.
 * ML-KEM decapsulation never fails on a well-sized ciphertext (FIPS 203
 * implicit rejection): a tampered ciphertext yields an unrelated secret, so
 * the AEAD tag is what detects it.
 */
EncryptionResult KemDecapsulate(
    KeyExchangeAlgorithm algorithm, const uint8_t* private_key,
    size_t private_key_size, const uint8_t* ephemeral_public_key,
    size_t ephemeral_public_key_size, const uint8_t* kem_ciphertext,
    size_t kem_ciphertext_size, uint8_t* shared_secret);

/**
 * X-Wing combiner (Go 1.26 crypto/hpke.MLKEM768X25519):
 * SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || kXWingLabel).
 * All inputs 32 bytes. False if SHA3-256 is unavailable (fallback backend).
 */
bool XWingCombiner(const uint8_t* ss_mlkem, const uint8_t* ss_x25519,
                   const uint8_t* ct_x25519, const uint8_t* pk_x25519,
                   uint8_t* shared_secret);

// =============================================================================
// Authenticated encryption and KDFs for SDS ENC 1.0.3
// =============================================================================

/** SHA3-256 (FIPS 202). False on the fallback backend. */
bool Sha3_256Hash(const uint8_t* data, size_t size, uint8_t* hash);

/** SHAKE256 (FIPS 202) with out_size bytes of output. */
bool Shake256(const uint8_t* data, size_t size, uint8_t* out, size_t out_size);

/** HKDF-SHA384 (RFC 5869). HKDF() stays HKDF-SHA256. */
bool HKDFSha384(const uint8_t* ikm, size_t ikm_size, const uint8_t* salt,
                size_t salt_size, const uint8_t* info, size_t info_size,
                uint8_t* okm, size_t okm_size);

/**
 * Derive okm_size bytes with an ENC KDF:
 *   HKDF_SHA256: HKDF(ikm, salt, info)
 *   HKDF_SHA384: HKDFSha384(ikm, salt, info)
 *   SHAKE256:    SHAKE256(BE32(|salt|) || salt || BE32(|ikm|) || ikm || info)
 */
bool DeriveKeyWithKDF(KeyDerivationFunction kdf, const uint8_t* ikm,
                      size_t ikm_size, const uint8_t* salt, size_t salt_size,
                      const uint8_t* info, size_t info_size, uint8_t* okm,
                      size_t okm_size);

/**
 * AES-256-GCM. Encrypts `data` in place and writes the 16-byte tag.
 */
bool AesGcmEncrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size, uint8_t* tag);

/**
 * AES-256-GCM decrypt in place. False (data unchanged) if the tag does not
 * verify.
 */
bool AesGcmDecrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size,
                   const uint8_t* tag);

/**
 * The 12-byte nonce of a record: nonce_start + record_index as a 96-bit
 * big-endian addition (flatc-wasm's deriveNonce).
 */
void DeriveRecordNonce(const uint8_t* nonce_start, uint64_t record_index,
                       uint8_t* nonce);

/**
 * The 32-byte ENC session key of a KEM (or ECDH) shared secret:
 * KDF(ikm = shared_secret, no salt, info = ENC.CONTEXT bytes). With
 * HKDF_SHA256 this is the key flatc-wasm has always derived for the
 * classical exchanges. Build an EncryptionContext from it.
 */
bool DeriveEncSessionKey(KeyDerivationFunction kdf,
                         const uint8_t* shared_secret,
                         size_t shared_secret_size, const uint8_t* context,
                         size_t context_size, uint8_t* session_key);

/**
 * The [offset, length) of every encrypted instance in a buffer (the fields
 * EncryptBuffer format 3 and EncryptBufferAuthenticated encrypt), in buffer
 * order. For implementations in other languages and for tests.
 *
 * With `all_fields` the schema's (encrypted) attributes do not matter: every
 * scalar, string, struct and vector is listed, nested tables included. Offsets,
 * lengths and union types stay readable, so the buffer stays a FlatBuffer.
 *
 * Refuses a buffer in which a listed instance is also the value of a field
 * that is not listed (a shared string): encrypting it would change both.
 */
EncryptionResult GetEncryptedSpans(
    const uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, std::vector<std::pair<uint32_t, uint32_t>>* spans,
    bool all_fields = false);

/**
 * Authenticated field encryption (SymmetricAlgo AES_256_GCM). The same
 * (encrypted) fields as format 3 are encrypted in place, as one AES-256-GCM
 * message: their bytes in buffer order, under the record key
 * HKDF-SHA256(ctx key, no salt, "flatbuffers-buffer-gcm" || BE32(record_index))
 * and the nonce DeriveRecordNonce(nonce_start, record_index). The additional
 * data is the whole buffer with those bytes zeroed, followed by `aad`, so the
 * tag (ENC AUTH_TAG) also authenticates every unencrypted byte. Decryption
 * verifies the tag before changing any byte.
 */
EncryptionResult EncryptBufferAuthenticated(
    uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, const EncryptionContext& ctx, uint32_t record_index,
    const uint8_t* nonce_start, const uint8_t* aad, size_t aad_size,
    uint8_t* auth_tag);

EncryptionResult DecryptBufferAuthenticated(
    uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, const EncryptionContext& ctx, uint32_t record_index,
    const uint8_t* nonce_start, const uint8_t* aad, size_t aad_size,
    const uint8_t* auth_tag);

// =============================================================================
// Digital Signatures
// =============================================================================

/**
 * Generate a signing key pair
 *
 * @param algorithm The signature algorithm
 * @return KeyPair with private and public keys, or empty on error
 */
KeyPair GenerateSigningKeyPair(SignatureAlgorithm algorithm);

/**
 * Sign data with the specified algorithm
 *
 * @param algorithm The signature algorithm
 * @param private_key The signing private key
 * @param data Data to sign
 * @param data_size Size of data
 * @return Signature, or empty on error
 */
Signature Sign(
    SignatureAlgorithm algorithm,
    const uint8_t* private_key, size_t private_key_size,
    const uint8_t* data, size_t data_size);

/**
 * Verify a signature
 *
 * @param algorithm The signature algorithm
 * @param public_key The verification public key
 * @param data Original data that was signed
 * @param data_size Size of data
 * @param signature The signature to verify
 * @return true if signature is valid
 */
bool Verify(
    SignatureAlgorithm algorithm,
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size);

/**
 * Ed25519 sign
 */
Signature Ed25519Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size);

/**
 * Ed25519 verify
 */
bool Ed25519Verify(
    const uint8_t* public_key,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature);

/**
 * secp256k1 ECDSA sign
 */
Signature Secp256k1Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size);

/**
 * secp256k1 ECDSA verify
 */
bool Secp256k1Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size);

/**
 * P-256 ECDSA sign
 */
Signature P256Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size);

/**
 * P-256 ECDSA verify
 */
bool P256Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size);

/**
 * P-384 ECDSA sign
 */
Signature P384Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size);

/**
 * P-384 ECDSA verify
 */
bool P384Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size);

// =============================================================================
// Utility functions
// =============================================================================

/**
 * Inject external entropy into the RNG pool.
 * This is critical for WASM environments where the default entropy sources
 * may be limited. Call this with output from crypto.getRandomValues() or
 * similar high-quality entropy sources before generating keys.
 * @param seed Entropy bytes (recommended: 32-64 bytes)
 * @param size Size of seed data
 */
void InjectEntropy(const uint8_t* seed, size_t size);

/**
 * SHA-256 hash
 */
void Sha256Hash(const uint8_t* data, size_t size, uint8_t* hash);

/**
 * HKDF-SHA256 key derivation
 */
void HKDF(const uint8_t* ikm, size_t ikm_size,
          const uint8_t* salt, size_t salt_size,
          const uint8_t* info, size_t info_size,
          uint8_t* okm, size_t okm_size);

/**
 * Derive symmetric key from shared secret
 * @param salt Optional salt for HKDF (e.g. ephemeral public key) (Task 30)
 * @param salt_size Size of salt (0 for no salt)
 */
void DeriveSymmetricKey(
    const uint8_t* shared_secret, size_t shared_secret_size,
    const uint8_t* context, size_t context_size,
    uint8_t* key,
    const uint8_t* salt = nullptr, size_t salt_size = 0);

/**
 * HMAC-SHA256
 */
void HMACSha256(const uint8_t* key, size_t key_size,
                const uint8_t* data, size_t data_size,
                uint8_t* mac);

/**
 * HMAC-SHA256 verify (constant-time comparison)
 */
bool HMACSha256Verify(const uint8_t* key, size_t key_size,
                      const uint8_t* data, size_t data_size,
                      const uint8_t* mac);

/**
 * Check if a field has the "encrypted" attribute
 */
bool IsFieldEncrypted(const reflection::Field* field);

/**
 * Get list of encrypted field IDs from a schema
 */
std::vector<uint16_t> GetEncryptedFieldIds(
    const uint8_t* schema,
    size_t schema_size,
    const char* root_type_name = nullptr);

// =============================================================================
// Internal implementation details
// =============================================================================

namespace internal {

/**
 * Key derivation
 */
void DeriveKey(const uint8_t* master_key, size_t master_key_size,
               const uint8_t* info, size_t info_size,
               uint8_t* out_key, size_t out_key_size);

/**
 * AES block cipher (single block)
 */
void AESEncryptBlock(const uint8_t* key, const uint8_t* input, uint8_t* output);

/**
 * Generate AES-CTR keystream
 */
void AESCTRKeystream(const uint8_t* key, const uint8_t* nonce,
                     uint8_t* keystream, size_t length);

/**
 * Format 2 (legacy): process a table recursively, encrypting marked fields
 */
EncryptionResult ProcessTable(
    uint8_t* buffer,
    size_t buffer_size,
    const reflection::Object* object,
    const reflection::Schema* schema,
    uoffset_t table_offset,
    const EncryptionContext& ctx,
    bool encrypt);

}  // namespace internal

// =============================================================================
// FIPS Mode (Task 34)
// =============================================================================

/**
 * Enable FIPS mode. Only available with OpenSSL backend.
 * When active, X25519 and secp256k1 are rejected (use P-256/P-384 instead).
 * @return true if FIPS mode was successfully enabled
 */
bool EnableFIPSMode();

/**
 * Check if FIPS mode is active
 */
bool IsFIPSMode();

// =============================================================================
// Inline helpers for generated code
// =============================================================================

namespace encryption {

/**
 * Decrypt a scalar value and return it.
 * This is used by generated code to transparently decrypt values.
 */
template<typename T>
inline T DecryptScalar(T value, const EncryptionContext* ctx, uint16_t field_id) {
  if (ctx == nullptr) return value;
  ::flatbuffers::DecryptScalar(reinterpret_cast<uint8_t*>(&value), sizeof(T), *ctx, field_id);
  return value;
}

/**
 * Decrypt a string value and return it.
 * For FlatBuffers strings, this operates on a copy.
 */
inline const String* DecryptString(const String* str, const EncryptionContext* ctx, uint16_t /*field_id*/) {
  if (str == nullptr || ctx == nullptr) return str;
  // Note: For zero-copy semantics, the caller should decrypt the buffer once
  // rather than per-access. This returns the string as-is since we can't
  // modify the const pointer. For proper decryption, use DecryptBuffer().
  // This placeholder allows the generated code to compile.
  return str;
}

}  // namespace encryption

}  // namespace flatbuffers

#endif  // FLATBUFFERS_ENCRYPTION_H_
