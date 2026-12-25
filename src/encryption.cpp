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

#include "flatbuffers/encryption.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>

#ifdef FLATBUFFERS_USE_CRYPTOPP
// Crypto++ headers
#include <cryptopp/aes.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/hmac.h>
#include <cryptopp/modes.h>
#include <cryptopp/nbtheory.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>
#include <cryptopp/xed25519.h>

// FIPS 203 ML-KEM from mlkem-native v1.0.0 (CMake/MlkemNative.cmake,
// src/mlkem_native_all.c). Each returns 0 on success.
extern "C" {
int fb_mlkem768_keypair_derand(uint8_t* pk, uint8_t* sk, const uint8_t* coins);
int fb_mlkem768_enc_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
                           const uint8_t* coins);
int fb_mlkem768_dec(uint8_t* ss, const uint8_t* ct, const uint8_t* sk);
int fb_mlkem1024_keypair_derand(uint8_t* pk, uint8_t* sk, const uint8_t* coins);
int fb_mlkem1024_enc_derand(uint8_t* ct, uint8_t* ss, const uint8_t* pk,
                            const uint8_t* coins);
int fb_mlkem1024_dec(uint8_t* ss, const uint8_t* ct, const uint8_t* sk);
}
#endif

namespace flatbuffers {

namespace internal {

// Post-quantum key exchange helpers. Each backend below defines them; they are
// used only in this file, and are declared here so every definition has a
// previous declaration (-Wmissing-declarations).
bool RandomBytes(uint8_t* out, size_t size);
bool X25519PublicFromPrivate(const uint8_t* private_key, uint8_t* public_key);
bool MlKemPublicKeyFromSeed(int level, const uint8_t* seed, uint8_t* public_key);
bool MlKemEncapsulate(int level, const uint8_t* public_key, const uint8_t* coins,
                      uint8_t* ciphertext, uint8_t* shared_secret);
bool MlKemDecapsulate(int level, const uint8_t* seed, const uint8_t* ciphertext,
                      uint8_t* shared_secret);

}  // namespace internal

// =============================================================================
// Secure Memory Clearing (VULN-NEW-002 fix)
// =============================================================================

// Secure memory clear that resists compiler optimization.
// Uses platform-specific guaranteed-not-optimized-away primitives (Task 46).
static void SecureClear(void* ptr, size_t size) {
  if (ptr && size > 0) {
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(ptr, size);
#elif defined(__OpenBSD__)
    explicit_bzero(ptr, size);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < size; i++) {
      p[i] = 0;
    }
#endif
  }
}

#ifdef FLATBUFFERS_USE_CRYPTOPP

// RAII wrapper for secure clearing of std::vector
template<typename T>
class SecureVector {
 public:
  std::vector<T> data;

  explicit SecureVector(size_t size) : data(size) {}
  SecureVector(const T* src, size_t size) : data(src, src + size) {}

  ~SecureVector() {
    SecureClear(data.data(), data.size() * sizeof(T));
  }

  T* get() { return data.data(); }
  const T* get() const { return data.data(); }
  size_t size() const { return data.size(); }

  // Prevent copying
  SecureVector(const SecureVector&) = delete;
  SecureVector& operator=(const SecureVector&) = delete;

  // Allow moving
  SecureVector(SecureVector&& other) noexcept : data(std::move(other.data)) {}
  SecureVector& operator=(SecureVector&& other) noexcept {
    if (this != &other) {
      SecureClear(data.data(), data.size() * sizeof(T));
      data = std::move(other.data);
    }
    return *this;
  }
};

// =============================================================================
// Crypto++ Implementation
// =============================================================================

// Global RNG that can be seeded with external entropy
// This is critical for WASM environments where AutoSeededRandomPool
// may not have access to good entropy sources like /dev/urandom
static CryptoPP::AutoSeededRandomPool& GetGlobalRNG() {
  static CryptoPP::AutoSeededRandomPool rng;
  return rng;
}

// Inject external entropy into the global RNG
// This should be called from JavaScript with crypto.getRandomValues() output
void InjectEntropy(const uint8_t* seed, size_t size) {
  if (seed && size > 0) {
    GetGlobalRNG().IncorporateEntropy(seed, size);
  }
}

namespace internal {

void AESEncryptBlock(const uint8_t* key, const uint8_t* input, uint8_t* output) {
  CryptoPP::AES::Encryption aes(key, CryptoPP::AES::MAX_KEYLENGTH);
  aes.ProcessBlock(input, output);
}

void AESCTRKeystream(const uint8_t* key, const uint8_t* nonce,
                     uint8_t* keystream, size_t length) {
  CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption enc;
  enc.SetKeyWithIV(key, 32, nonce, 16);
  memset(keystream, 0, length);
  enc.ProcessData(keystream, keystream, length);
}

void DeriveKey(const uint8_t* master_key, size_t master_key_size,
               const uint8_t* info, size_t info_size,
               uint8_t* out_key, size_t out_key_size) {
  CryptoPP::HKDF<CryptoPP::SHA256> hkdf;
  hkdf.DeriveKey(out_key, out_key_size,
                 master_key, master_key_size,
                 nullptr, 0,  // no salt
                 info, info_size);
}

}  // namespace internal

// SHA-256 hash
void Sha256Hash(const uint8_t* data, size_t size, uint8_t* hash) {
  CryptoPP::SHA256 sha;
  sha.CalculateDigest(hash, data, size);
}

// HKDF-SHA256
void HKDF(const uint8_t* ikm, size_t ikm_size,
          const uint8_t* salt, size_t salt_size,
          const uint8_t* info, size_t info_size,
          uint8_t* okm, size_t okm_size) {
  CryptoPP::HKDF<CryptoPP::SHA256> hkdf;
  hkdf.DeriveKey(okm, okm_size,
                 ikm, ikm_size,
                 salt, salt_size,
                 info, info_size);
}

// Derive symmetric key from shared secret
// Salt parameter (Task 30): use ephemeral public key as salt for better key separation
void DeriveSymmetricKey(
    const uint8_t* shared_secret, size_t shared_secret_size,
    const uint8_t* context, size_t context_size,
    uint8_t* key,
    const uint8_t* salt, size_t salt_size) {
  HKDF(shared_secret, shared_secret_size,
       salt, salt_size,
       context, context_size,
       key, kEncryptionKeySize);
}

// HMAC-SHA256
void HMACSha256(const uint8_t* key, size_t key_size,
                const uint8_t* data, size_t data_size,
                uint8_t* mac) {
  CryptoPP::HMAC<CryptoPP::SHA256> hmac(key, key_size);
  hmac.CalculateDigest(mac, data, data_size);
}

// HMAC-SHA256 verify (constant-time)
bool HMACSha256Verify(const uint8_t* key, size_t key_size,
                      const uint8_t* data, size_t data_size,
                      const uint8_t* mac) {
  CryptoPP::HMAC<CryptoPP::SHA256> hmac(key, key_size);
  return hmac.VerifyDigest(mac, data, data_size);
}

// AES-256-CTR encryption
void EncryptBytes(uint8_t* data, size_t size,
                  const uint8_t* key, const uint8_t* iv) {
  if (!data || size == 0 || !key || !iv) return;

  CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption enc;
  enc.SetKeyWithIV(key, 32, iv, 16);
  enc.ProcessData(data, data, size);
}

// =============================================================================
// X25519 Key Exchange
// =============================================================================

KeyPair X25519GenerateKeyPair() {
  KeyPair kp;
  kp.private_key.resize(kX25519PrivateKeySize);
  kp.public_key.resize(kX25519PublicKeySize);

  CryptoPP::x25519 x25519;
  x25519.GenerateKeyPair(GetGlobalRNG(), kp.private_key.data(), kp.public_key.data());
  return kp;
}

bool X25519SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key,
    uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  CryptoPP::x25519 x25519;
  return x25519.Agree(shared_secret, private_key, public_key);
}

// =============================================================================
// secp256k1 Key Exchange and Signatures
// =============================================================================

KeyPair Secp256k1GenerateKeyPair() {
  KeyPair kp;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey privateKey;
    privateKey.Initialize(GetGlobalRNG(), CryptoPP::ASN1::secp256k1());

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PublicKey publicKey;
    privateKey.MakePublicKey(publicKey);

    // Export private key (32 bytes)
    kp.private_key.resize(kSecp256k1PrivateKeySize);
    privateKey.GetPrivateExponent().Encode(kp.private_key.data(), kSecp256k1PrivateKeySize);

    // Export compressed public key (33 bytes)
    const CryptoPP::ECP::Point& q = publicKey.GetPublicElement();
    kp.public_key.resize(kSecp256k1PublicKeySize);
    kp.public_key[0] = q.y.IsOdd() ? 0x03 : 0x02;
    q.x.Encode(kp.public_key.data() + 1, 32);

  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in key generation\n");
#endif
    kp.private_key.clear();
    kp.public_key.clear();
  }

  return kp;
}

bool Secp256k1SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  try {
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdh(CryptoPP::ASN1::secp256k1());

    // Decompress public key if needed
    // SECURITY FIX (VULN-NEW-002): Use SecureVector for sensitive data
    SecureVector<uint8_t> uncompressed(65);
    const uint8_t* pub_ptr = public_key;
    size_t pub_len = public_key_size;

    if (public_key_size == 33 && (public_key[0] == 0x02 || public_key[0] == 0x03)) {
      // Compressed format - decompress
      CryptoPP::Integer x(public_key + 1, 32);
      const CryptoPP::ECP& curve = ecdh.GetGroupParameters().GetCurve();

      // y^2 = x^3 + 7 (secp256k1)
      CryptoPP::Integer y2 = (x * x * x + 7) % curve.GetField().GetModulus();
      CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, curve.GetField().GetModulus());

      // SECURITY FIX (VULN-NEW-003): Validate point is on curve
      CryptoPP::ECP::Point point(x, y);
      if (!curve.VerifyPoint(point)) {
        return false;  // Invalid public key - not on curve
      }

      if ((public_key[0] == 0x03) != y.IsOdd()) {
        y = curve.GetField().GetModulus() - y;
      }

      uncompressed.data[0] = 0x04;
      x.Encode(uncompressed.get() + 1, 32);
      y.Encode(uncompressed.get() + 33, 32);
      pub_ptr = uncompressed.get();
      pub_len = 65;
    }

    // Perform ECDH - use SecureVector for private key copy
    SecureVector<uint8_t> priv_full(ecdh.PrivateKeyLength());
    SecureVector<uint8_t> pub_full(ecdh.PublicKeyLength());

    // Copy private key (zero-padded)
    memset(priv_full.get(), 0, priv_full.size());
    memcpy(priv_full.get() + priv_full.size() - 32, private_key, 32);

    // Copy public key
    if (pub_len == 65) {
      memcpy(pub_full.get(), pub_ptr, pub_len);
    } else {
      return false;
    }

    return ecdh.Agree(shared_secret, priv_full.get(), pub_full.get());
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

// SECURITY FIX (VULN-NEW-004): Helper to normalize ECDSA signature to low-S form
// This prevents signature malleability (BIP-62/BIP-66 style)
static void NormalizeLowS(std::vector<uint8_t>& sig_data,
                          const CryptoPP::Integer& curve_order) {
  if (sig_data.empty()) return;

  // Crypto++ ECDSA signatures are in IEEE P1363 format: r || s (each half the signature length)
  size_t half_len = sig_data.size() / 2;
  if (sig_data.size() != half_len * 2) return;  // Invalid length

  // Extract s from the second half
  CryptoPP::Integer s(sig_data.data() + half_len, half_len);

  // Check if s > n/2 (high-S)
  CryptoPP::Integer half_order = curve_order >> 1;  // n / 2
  if (s > half_order) {
    // Normalize: s = n - s
    CryptoPP::Integer low_s = curve_order - s;
    low_s.Encode(sig_data.data() + half_len, half_len);
  }
}

Signature Secp256k1Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size) {
  Signature sig;
  sig.algorithm = SignatureAlgorithm::Secp256k1_ECDSA;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey key;
    key.Initialize(CryptoPP::ASN1::secp256k1(),
                   CryptoPP::Integer(private_key, kSecp256k1PrivateKeySize));

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer(key);
    sig.data.resize(signer.MaxSignatureLength());
    size_t sigLen = signer.SignMessage(GetGlobalRNG(), data, data_size, sig.data.data());
    sig.data.resize(sigLen);

    // SECURITY FIX (VULN-NEW-004): Enforce low-S to prevent signature malleability
    const CryptoPP::Integer& order = key.GetGroupParameters().GetSubgroupOrder();
    NormalizeLowS(sig.data, order);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in signing\n");
#endif
    sig.data.clear();
  }

  return sig;
}

bool Secp256k1Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size) {
  if (!public_key || public_key_size < 33 || !data || !signature) return false;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PublicKey key;

    // Decompress public key
    CryptoPP::Integer x(public_key + 1, 32);
    const CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>& params =
        CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>(CryptoPP::ASN1::secp256k1());
    const CryptoPP::ECP& curve = params.GetCurve();

    CryptoPP::Integer y2 = (x * x * x + 7) % curve.GetField().GetModulus();
    CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, curve.GetField().GetModulus());

    if ((public_key[0] == 0x03) != y.IsOdd()) {
      y = curve.GetField().GetModulus() - y;
    }

    // SECURITY FIX (VULN-NEW-003): Validate point is on curve
    CryptoPP::ECP::Point point(x, y);
    if (!curve.VerifyPoint(point)) {
      return false;  // Invalid public key - not on curve
    }

    key.Initialize(CryptoPP::ASN1::secp256k1(), point);

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Verifier verifier(key);
    return verifier.VerifyMessage(data, data_size, signature, signature_size);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

// =============================================================================
// P-256 Key Exchange and Signatures
// =============================================================================

KeyPair P256GenerateKeyPair() {
  KeyPair kp;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey privateKey;
    privateKey.Initialize(GetGlobalRNG(), CryptoPP::ASN1::secp256r1());

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PublicKey publicKey;
    privateKey.MakePublicKey(publicKey);

    // Export private key (32 bytes)
    kp.private_key.resize(kP256PrivateKeySize);
    privateKey.GetPrivateExponent().Encode(kp.private_key.data(), kP256PrivateKeySize);

    // Export compressed public key (33 bytes)
    const CryptoPP::ECP::Point& q = publicKey.GetPublicElement();
    kp.public_key.resize(kP256PublicKeySize);
    kp.public_key[0] = q.y.IsOdd() ? 0x03 : 0x02;
    q.x.Encode(kp.public_key.data() + 1, 32);

  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in key generation\n");
#endif
    kp.private_key.clear();
    kp.public_key.clear();
  }

  return kp;
}

bool P256SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  try {
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdh(CryptoPP::ASN1::secp256r1());

    // SECURITY FIX (VULN-NEW-002): Use SecureVector for sensitive data
    SecureVector<uint8_t> uncompressed(65);
    const uint8_t* pub_ptr = public_key;
    size_t pub_len = public_key_size;

    if (public_key_size == 33 && (public_key[0] == 0x02 || public_key[0] == 0x03)) {
      CryptoPP::Integer x(public_key + 1, 32);
      const CryptoPP::ECP& curve = ecdh.GetGroupParameters().GetCurve();
      const CryptoPP::Integer& p = curve.GetField().GetModulus();
      const CryptoPP::Integer& b = curve.GetB();

      // y^2 = x^3 - 3x + b (mod p)
      CryptoPP::Integer y2 = (x * x * x - 3 * x + b) % p;
      CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, p);

      // SECURITY FIX (VULN-NEW-003): Validate point is on curve
      CryptoPP::ECP::Point point(x, y);
      if (!curve.VerifyPoint(point)) {
        return false;  // Invalid public key - not on curve
      }

      if ((public_key[0] == 0x03) != y.IsOdd()) {
        y = p - y;
      }

      uncompressed.data[0] = 0x04;
      x.Encode(uncompressed.get() + 1, 32);
      y.Encode(uncompressed.get() + 33, 32);
      pub_ptr = uncompressed.get();
      pub_len = 65;
    }

    SecureVector<uint8_t> priv_full(ecdh.PrivateKeyLength());
    SecureVector<uint8_t> pub_full(ecdh.PublicKeyLength());

    memset(priv_full.get(), 0, priv_full.size());
    memcpy(priv_full.get() + priv_full.size() - 32, private_key, 32);

    if (pub_len == 65) {
      memcpy(pub_full.get(), pub_ptr, pub_len);
    } else {
      return false;
    }

    return ecdh.Agree(shared_secret, priv_full.get(), pub_full.get());
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

Signature P256Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size) {
  Signature sig;
  sig.algorithm = SignatureAlgorithm::P256_ECDSA;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey key;
    key.Initialize(CryptoPP::ASN1::secp256r1(),
                   CryptoPP::Integer(private_key, kP256PrivateKeySize));

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer(key);
    sig.data.resize(signer.MaxSignatureLength());
    size_t sigLen = signer.SignMessage(GetGlobalRNG(), data, data_size, sig.data.data());
    sig.data.resize(sigLen);

    // SECURITY FIX (VULN-NEW-004): Enforce low-S to prevent signature malleability
    const CryptoPP::Integer& order = key.GetGroupParameters().GetSubgroupOrder();
    NormalizeLowS(sig.data, order);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in signing\n");
#endif
    sig.data.clear();
  }

  return sig;
}

bool P256Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size) {
  if (!public_key || public_key_size < 33 || !data || !signature) return false;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PublicKey key;

    CryptoPP::Integer x(public_key + 1, 32);
    const CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>& params =
        CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>(CryptoPP::ASN1::secp256r1());
    const CryptoPP::ECP& curve = params.GetCurve();
    const CryptoPP::Integer& p = curve.GetField().GetModulus();
    const CryptoPP::Integer& b = curve.GetB();

    CryptoPP::Integer y2 = (x * x * x - 3 * x + b) % p;
    CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, p);

    if ((public_key[0] == 0x03) != y.IsOdd()) {
      y = p - y;
    }

    // SECURITY FIX (VULN-NEW-003): Validate point is on curve
    CryptoPP::ECP::Point point(x, y);
    if (!curve.VerifyPoint(point)) {
      return false;  // Invalid public key - not on curve
    }

    key.Initialize(CryptoPP::ASN1::secp256r1(), point);

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Verifier verifier(key);
    return verifier.VerifyMessage(data, data_size, signature, signature_size);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

// =============================================================================
// P-384 Key Exchange and Signatures
// =============================================================================

KeyPair P384GenerateKeyPair() {
  KeyPair kp;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::PrivateKey privateKey;
    privateKey.Initialize(GetGlobalRNG(), CryptoPP::ASN1::secp384r1());

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::PublicKey publicKey;
    privateKey.MakePublicKey(publicKey);

    // Export private key (48 bytes)
    kp.private_key.resize(kP384PrivateKeySize);
    privateKey.GetPrivateExponent().Encode(kp.private_key.data(), kP384PrivateKeySize);

    // Export compressed public key (49 bytes)
    const CryptoPP::ECP::Point& q = publicKey.GetPublicElement();
    kp.public_key.resize(kP384PublicKeySize);
    kp.public_key[0] = q.y.IsOdd() ? 0x03 : 0x02;
    q.x.Encode(kp.public_key.data() + 1, 48);

  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in key generation\n");
#endif
    kp.private_key.clear();
    kp.public_key.clear();
  }

  return kp;
}

bool P384SharedSecret(
    const uint8_t* private_key,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  try {
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdh(CryptoPP::ASN1::secp384r1());

    // SECURITY FIX (VULN-NEW-002): Use SecureVector for sensitive data
    SecureVector<uint8_t> uncompressed(97);
    const uint8_t* pub_ptr = public_key;
    size_t pub_len = public_key_size;

    if (public_key_size == 49 && (public_key[0] == 0x02 || public_key[0] == 0x03)) {
      CryptoPP::Integer x(public_key + 1, 48);
      const CryptoPP::ECP& curve = ecdh.GetGroupParameters().GetCurve();
      const CryptoPP::Integer& p = curve.GetField().GetModulus();
      const CryptoPP::Integer& b = curve.GetB();

      // y^2 = x^3 - 3x + b (mod p)
      CryptoPP::Integer y2 = (x * x * x - 3 * x + b) % p;
      CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, p);

      // SECURITY FIX (VULN-NEW-003): Validate point is on curve
      CryptoPP::ECP::Point point(x, y);
      if (!curve.VerifyPoint(point)) {
        return false;  // Invalid public key - not on curve
      }

      if ((public_key[0] == 0x03) != y.IsOdd()) {
        y = p - y;
      }

      uncompressed.data[0] = 0x04;
      x.Encode(uncompressed.get() + 1, 48);
      y.Encode(uncompressed.get() + 49, 48);
      pub_ptr = uncompressed.get();
      pub_len = 97;
    }

    SecureVector<uint8_t> priv_full(ecdh.PrivateKeyLength());
    SecureVector<uint8_t> pub_full(ecdh.PublicKeyLength());

    memset(priv_full.get(), 0, priv_full.size());
    memcpy(priv_full.get() + priv_full.size() - 48, private_key, 48);

    if (pub_len == 97) {
      memcpy(pub_full.get(), pub_ptr, pub_len);
    } else {
      return false;
    }

    // P-384 shared secret is 48 bytes - use SecureVector for this too
    SecureVector<uint8_t> raw_secret(48);
    if (!ecdh.Agree(raw_secret.get(), priv_full.get(), pub_full.get())) {
      return false;
    }
    // Hash the 48-byte secret down to 32 bytes for symmetric key use
    Sha256Hash(raw_secret.get(), raw_secret.size(), shared_secret);
    return true;
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

Signature P384Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size) {
  Signature sig;
  sig.algorithm = SignatureAlgorithm::P384_ECDSA;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::PrivateKey key;
    key.Initialize(CryptoPP::ASN1::secp384r1(),
                   CryptoPP::Integer(private_key, kP384PrivateKeySize));

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::Signer signer(key);
    sig.data.resize(signer.MaxSignatureLength());
    size_t sigLen = signer.SignMessage(GetGlobalRNG(), data, data_size, sig.data.data());
    sig.data.resize(sigLen);

    // SECURITY FIX (VULN-NEW-004): Enforce low-S to prevent signature malleability
    const CryptoPP::Integer& order = key.GetGroupParameters().GetSubgroupOrder();
    NormalizeLowS(sig.data, order);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in signing\n");
#endif
    sig.data.clear();
  }

  return sig;
}

bool P384Verify(
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size) {
  if (!public_key || public_key_size < 49 || !data || !signature) return false;

  try {
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::PublicKey key;

    CryptoPP::Integer x(public_key + 1, 48);
    const CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>& params =
        CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>(CryptoPP::ASN1::secp384r1());
    const CryptoPP::ECP& curve = params.GetCurve();
    const CryptoPP::Integer& p = curve.GetField().GetModulus();
    const CryptoPP::Integer& b = curve.GetB();

    CryptoPP::Integer y2 = (x * x * x - 3 * x + b) % p;
    CryptoPP::Integer y = CryptoPP::ModularSquareRoot(y2, p);

    if ((public_key[0] == 0x03) != y.IsOdd()) {
      y = p - y;
    }

    // SECURITY FIX (VULN-NEW-003): Validate point is on curve
    CryptoPP::ECP::Point point(x, y);
    if (!curve.VerifyPoint(point)) {
      return false;  // Invalid public key - not on curve
    }

    key.Initialize(CryptoPP::ASN1::secp384r1(), point);

    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::Verifier verifier(key);
    return verifier.VerifyMessage(data, data_size, signature, signature_size);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

// =============================================================================
// Ed25519 Signatures
// =============================================================================

KeyPair GenerateSigningKeyPair(SignatureAlgorithm algorithm) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519: {
      KeyPair kp;
      kp.private_key.resize(kEd25519PrivateKeySize);
      kp.public_key.resize(kEd25519PublicKeySize);

      CryptoPP::ed25519::Signer signer;
      signer.AccessPrivateKey().GenerateRandom(GetGlobalRNG());

      // Get private key (seed)
      const CryptoPP::ed25519PrivateKey& privKey =
          dynamic_cast<const CryptoPP::ed25519PrivateKey&>(signer.GetPrivateKey());
      memcpy(kp.private_key.data(), privKey.GetPrivateKeyBytePtr(), 32);
      memcpy(kp.private_key.data() + 32, privKey.GetPublicKeyBytePtr(), 32);
      memcpy(kp.public_key.data(), privKey.GetPublicKeyBytePtr(), 32);

      return kp;
    }
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1GenerateKeyPair();
    case SignatureAlgorithm::P256_ECDSA:
      return P256GenerateKeyPair();
    case SignatureAlgorithm::P384_ECDSA:
      return P384GenerateKeyPair();
    default:
      return KeyPair{};
  }
}

Signature Ed25519Sign(
    const uint8_t* private_key,
    const uint8_t* data, size_t data_size) {
  Signature sig;
  sig.algorithm = SignatureAlgorithm::Ed25519;

  try {
    CryptoPP::ed25519::Signer signer(private_key);
    sig.data.resize(kEd25519SignatureSize);
    signer.SignMessage(CryptoPP::NullRNG(), data, data_size, sig.data.data());
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in signing\n");
#endif
    sig.data.clear();
  }

  return sig;
}

bool Ed25519Verify(
    const uint8_t* public_key,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature) {
  try {
    CryptoPP::ed25519::Verifier verifier(public_key);
    return verifier.VerifyMessage(data, data_size, signature, kEd25519SignatureSize);
  } catch (...) {
#ifdef FLATBUFFERS_DEBUG
    fprintf(stderr, "[flatbuffers] crypto exception in operation\n");
#endif
    return false;
  }
}

// FIPS mode not available with Crypto++ backend
bool EnableFIPSMode() { return false; }
bool IsFIPSMode() { return false; }

// =============================================================================
// SDS ENC 1.0.3 primitives: SHA3, SHAKE256, HKDF-SHA384, AES-256-GCM, ML-KEM
// =============================================================================

bool Sha3_256Hash(const uint8_t* data, size_t size, uint8_t* hash) {
  if ((!data && size) || !hash) return false;
  CryptoPP::SHA3_256 sha3;
  sha3.CalculateDigest(hash, data, size);
  return true;
}

bool Shake256(const uint8_t* data, size_t size, uint8_t* out, size_t out_size) {
  if ((!data && size) || !out || out_size == 0) return false;
  CryptoPP::SHAKE256 shake(static_cast<unsigned int>(out_size));
  shake.Update(data, size);
  shake.TruncatedFinal(out, out_size);
  return true;
}

bool HKDFSha384(const uint8_t* ikm, size_t ikm_size, const uint8_t* salt,
                size_t salt_size, const uint8_t* info, size_t info_size,
                uint8_t* okm, size_t okm_size) {
  if (!ikm || !okm || okm_size == 0 || okm_size > 255 * kSha384Size) {
    return false;
  }
  CryptoPP::HKDF<CryptoPP::SHA384> hkdf;
  hkdf.DeriveKey(okm, okm_size, ikm, ikm_size, salt, salt_size, info,
                 info_size);
  return true;
}

bool AesGcmEncrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size, uint8_t* tag) {
  if (!key || !nonce || !tag || (!data && size) || (!aad && aad_size)) {
    return false;
  }
  try {
    CryptoPP::GCM<CryptoPP::AES>::Encryption enc;
    enc.SetKeyWithIV(key, kEncryptionKeySize, nonce, kAESGCMNonceSize);
    enc.EncryptAndAuthenticate(data, tag, kAESGCMTagSize, nonce,
                               kAESGCMNonceSize, aad, aad_size, data, size);
    return true;
  } catch (const CryptoPP::Exception&) {
    return false;
  }
}

bool AesGcmDecrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size,
                   const uint8_t* tag) {
  if (!key || !nonce || !tag || (!data && size) || (!aad && aad_size)) {
    return false;
  }
  try {
    SecureVector<uint8_t> plain(size);
    CryptoPP::GCM<CryptoPP::AES>::Decryption dec;
    dec.SetKeyWithIV(key, kEncryptionKeySize, nonce, kAESGCMNonceSize);
    if (!dec.DecryptAndVerify(plain.get(), tag, kAESGCMTagSize, nonce,
                              kAESGCMNonceSize, aad, aad_size, data, size)) {
      return false;
    }
    if (size) memcpy(data, plain.get(), size);
    return true;
  } catch (const CryptoPP::Exception&) {
    return false;
  }
}

namespace internal {

bool RandomBytes(uint8_t* out, size_t size) {
  if (!out) return false;
  GetGlobalRNG().GenerateBlock(out, size);
  return true;
}

bool X25519PublicFromPrivate(const uint8_t* private_key, uint8_t* public_key) {
  if (!private_key || !public_key) return false;
  CryptoPP::x25519 x25519;
  x25519.GeneratePublicKey(GetGlobalRNG(), private_key, public_key);
  return true;
}

// ML-KEM expanded decapsulation-key sizes (FIPS 203 table 3).
constexpr size_t kMLKEM768DecapsulationKeySize = 2400;
constexpr size_t kMLKEM1024DecapsulationKeySize = 3168;

bool MlKemPublicKeyFromSeed(int level, const uint8_t* seed,
                            uint8_t* public_key) {
  if (!seed || !public_key) return false;
  if (level == 768) {
    SecureVector<uint8_t> sk(kMLKEM768DecapsulationKeySize);
    return fb_mlkem768_keypair_derand(public_key, sk.get(), seed) == 0;
  }
  if (level == 1024) {
    SecureVector<uint8_t> sk(kMLKEM1024DecapsulationKeySize);
    return fb_mlkem1024_keypair_derand(public_key, sk.get(), seed) == 0;
  }
  return false;
}

bool MlKemEncapsulate(int level, const uint8_t* public_key,
                      const uint8_t* message, uint8_t* ciphertext,
                      uint8_t* shared_secret) {
  if (!public_key || !message || !ciphertext || !shared_secret) return false;
  if (level == 768) {
    return fb_mlkem768_enc_derand(ciphertext, shared_secret, public_key,
                                  message) == 0;
  }
  if (level == 1024) {
    return fb_mlkem1024_enc_derand(ciphertext, shared_secret, public_key,
                                   message) == 0;
  }
  return false;
}

bool MlKemDecapsulate(int level, const uint8_t* seed, const uint8_t* ciphertext,
                      uint8_t* shared_secret) {
  if (!seed || !ciphertext || !shared_secret) return false;
  if (level == 768) {
    std::vector<uint8_t> pk(kMLKEM768PublicKeySize);
    SecureVector<uint8_t> sk(kMLKEM768DecapsulationKeySize);
    return fb_mlkem768_keypair_derand(pk.data(), sk.get(), seed) == 0 &&
           fb_mlkem768_dec(shared_secret, ciphertext, sk.get()) == 0;
  }
  if (level == 1024) {
    std::vector<uint8_t> pk(kMLKEM1024PublicKeySize);
    SecureVector<uint8_t> sk(kMLKEM1024DecapsulationKeySize);
    return fb_mlkem1024_keypair_derand(pk.data(), sk.get(), seed) == 0 &&
           fb_mlkem1024_dec(shared_secret, ciphertext, sk.get()) == 0;
  }
  return false;
}

}  // namespace internal

#elif defined(FLATBUFFERS_USE_OPENSSL)

// =============================================================================
// OpenSSL Implementation - FIPS Compliant
// =============================================================================
// When OpenSSL is available, use EVP APIs for FIPS-validated algorithms.
// Supports: AES-256-CTR, HKDF-SHA256, P-256, P-384, ECDH, ECDSA.
// X25519 and Ed25519 supported via OpenSSL 1.1.1+.
// secp256k1 supported via OpenSSL with custom curve registration.

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/hmac.h>
#include <openssl/provider.h>

// FIPS mode initialization (Task 34)
static bool g_fips_mode = false;

bool EnableFIPSMode() {
  OSSL_PROVIDER* fips = OSSL_PROVIDER_load(NULL, "fips");
  if (!fips) return false;
  OSSL_PROVIDER* base = OSSL_PROVIDER_load(NULL, "base");
  if (!base) {
    OSSL_PROVIDER_unload(fips);
    return false;
  }
  g_fips_mode = true;
  return true;
}

bool IsFIPSMode() {
  return g_fips_mode;
}

// Secure clear for vectors
static void SecureClearVector(std::vector<uint8_t>& v) {
  if (!v.empty()) {
    SecureClear(v.data(), v.size());
  }
}

// Thread-safe entropy pool
static std::vector<uint8_t> g_entropy_pool;

void InjectEntropy(const uint8_t* seed, size_t size) {
  if (seed && size > 0) {
    RAND_seed(seed, static_cast<int>(size));
  }
}

// --- AES-256-CTR ---

void EncryptBytes(uint8_t* data, size_t size,
                  const uint8_t* key, const uint8_t* iv) {
  if (!data || !key || !iv || size == 0) return;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return;

  int outlen = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key, iv) == 1) {
    EVP_EncryptUpdate(ctx, data, &outlen, data, static_cast<int>(size));
    int final_len = 0;
    EVP_EncryptFinal_ex(ctx, data + outlen, &final_len);
  }
  EVP_CIPHER_CTX_free(ctx);
}

// --- SHA-256 ---

void Sha256Hash(const uint8_t* data, size_t size, uint8_t* hash) {
  if (!data || !hash) return;
  unsigned int len = 32;
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (ctx) {
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, data, size);
    EVP_DigestFinal_ex(ctx, hash, &len);
    EVP_MD_CTX_free(ctx);
  }
}

// --- HKDF ---

void HKDF(const uint8_t* ikm, size_t ikm_size,
          const uint8_t* salt, size_t salt_size,
          const uint8_t* info, size_t info_size,
          uint8_t* okm, size_t okm_size) {
  if (!ikm || !okm || okm_size == 0) return;

  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  if (!pctx) return;

  if (EVP_PKEY_derive_init(pctx) <= 0 ||
      EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
      EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, static_cast<int>(ikm_size)) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return;
  }

  if (salt && salt_size > 0) {
    EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, static_cast<int>(salt_size));
  }
  if (info && info_size > 0) {
    EVP_PKEY_CTX_add1_hkdf_info(pctx, info, static_cast<int>(info_size));
  }

  size_t outlen = okm_size;
  EVP_PKEY_derive(pctx, okm, &outlen);
  EVP_PKEY_CTX_free(pctx);
}

// --- Key derivation utilities ---

void DeriveSymmetricKey(
    const uint8_t* shared_secret, size_t shared_secret_size,
    const uint8_t* context, size_t context_size,
    uint8_t* key,
    const uint8_t* salt, size_t salt_size) {
  HKDF(shared_secret, shared_secret_size, salt, salt_size,
       context, context_size, key, kEncryptionKeySize);
}

void HMACSha256(const uint8_t* key, size_t key_size,
                const uint8_t* data, size_t data_size,
                uint8_t* mac) {
  unsigned int mac_len = 32;
  HMAC(EVP_sha256(), key, static_cast<int>(key_size),
       data, data_size, mac, &mac_len);
}

bool HMACSha256Verify(const uint8_t* key, size_t key_size,
                      const uint8_t* data, size_t data_size,
                      const uint8_t* mac) {
  uint8_t computed[32];
  HMACSha256(key, key_size, data, data_size, computed);
  // Constant-time comparison
  uint8_t diff = 0;
  for (size_t i = 0; i < 32; i++) diff |= computed[i] ^ mac[i];
  SecureClear(computed, 32);
  return diff == 0;
}

namespace internal {

// Raw AES-256 single-block encrypt (FIPS 197), via EVP AES-256-ECB with
// padding disabled: equal to Crypto++'s and the fallback's AESEncryptBlock.
void AESEncryptBlock(const uint8_t* key, const uint8_t* input,
                     uint8_t* output) {
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    memset(output, 0, 16);
    return;
  }
  EVP_CIPHER_CTX_set_padding(ctx, 0);
  int outlen = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, key, nullptr) == 1 &&
      EVP_EncryptUpdate(ctx, output, &outlen, input, 16) == 1) {
    // outlen == 16; nothing further to finalize with padding disabled.
  } else {
    memset(output, 0, 16);
  }
  EVP_CIPHER_CTX_free(ctx);
}

// AES-256-CTR keystream (SP 800-38A): encrypt an all-zero buffer, equal to
// Crypto++'s and the fallback's AESCTRKeystream.
void AESCTRKeystream(const uint8_t* key, const uint8_t* nonce,
                     uint8_t* keystream, size_t length) {
  if (!keystream || length == 0) return;
  memset(keystream, 0, length);
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return;
  int outlen = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key, nonce) == 1) {
    EVP_EncryptUpdate(ctx, keystream, &outlen, keystream,
                      static_cast<int>(length));
  }
  EVP_CIPHER_CTX_free(ctx);
}

void DeriveKey(const uint8_t* master_key, size_t master_key_size,
               const uint8_t* info, size_t info_size,
               uint8_t* out_key, size_t out_key_size) {
  HKDF(master_key, master_key_size, nullptr, 0,
       info, info_size, out_key, out_key_size);
}
}  // namespace internal

// --- X25519 ---

KeyPair X25519GenerateKeyPair() {
  KeyPair kp;
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
  if (!pctx) return kp;
  if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return kp;
  }
  EVP_PKEY_CTX_free(pctx);

  size_t priv_len = kX25519PrivateKeySize, pub_len = kX25519PublicKeySize;
  kp.private_key.resize(priv_len);
  kp.public_key.resize(pub_len);
  EVP_PKEY_get_raw_private_key(pkey, kp.private_key.data(), &priv_len);
  EVP_PKEY_get_raw_public_key(pkey, kp.public_key.data(), &pub_len);
  EVP_PKEY_free(pkey);
  return kp;
}

bool X25519SharedSecret(const uint8_t* private_key,
                        const uint8_t* public_key,
                        uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                  private_key, kX25519PrivateKeySize);
  EVP_PKEY* pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                                public_key, kX25519PublicKeySize);
  if (!priv || !pub) {
    EVP_PKEY_free(priv);
    EVP_PKEY_free(pub);
    return false;
  }

  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
  bool ok = false;
  if (ctx && EVP_PKEY_derive_init(ctx) > 0 &&
      EVP_PKEY_derive_set_peer(ctx, pub) > 0) {
    size_t len = kX25519SharedSecretSize;
    ok = EVP_PKEY_derive(ctx, shared_secret, &len) > 0;
  }

  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(priv);
  EVP_PKEY_free(pub);
  return ok;
}

// --- P-256 ---

static KeyPair ECGenerateKeyPair(int nid, size_t priv_size, size_t /*pub_size*/) {
  KeyPair kp;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!pctx) return kp;
  EVP_PKEY* pkey = nullptr;
  if (EVP_PKEY_keygen_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return kp; }
  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, nid) <= 0) { EVP_PKEY_CTX_free(pctx); return kp; }
  if (EVP_PKEY_keygen(pctx, &pkey) <= 0) { EVP_PKEY_CTX_free(pctx); return kp; }
  EVP_PKEY_CTX_free(pctx);

  // Extract private key
  BIGNUM* priv_bn = nullptr;
  EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv_bn);
  if (priv_bn) {
    kp.private_key.resize(priv_size);
    int len = BN_bn2binpad(priv_bn, kp.private_key.data(), static_cast<int>(priv_size));
    if (len <= 0) kp.private_key.clear();
    BN_free(priv_bn);
  }

  // Extract compressed public key
  size_t pub_len = 0;
  EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0, &pub_len);
  std::vector<uint8_t> uncompressed(pub_len);
  EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, uncompressed.data(), pub_len, &pub_len);

  // Compress: take x-coord and prefix with 02/03 based on y parity
  if (pub_len > 0 && uncompressed[0] == 0x04) {
    size_t coord_size = (pub_len - 1) / 2;
    kp.public_key.resize(1 + coord_size);
    kp.public_key[0] = (uncompressed[pub_len - 1] & 1) ? 0x03 : 0x02;
    memcpy(kp.public_key.data() + 1, uncompressed.data() + 1, coord_size);
  }

  EVP_PKEY_free(pkey);
  return kp;
}

static bool ECSharedSecret(int nid, const uint8_t* private_key, size_t priv_size,
                           const uint8_t* public_key, size_t public_key_size,
                           uint8_t* shared_secret) {
  if (!private_key || !public_key || !shared_secret) return false;

  // Build private key EVP_PKEY
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  if (!bld) return false;
  const char* group_name = (nid == NID_X9_62_prime256v1) ? "P-256" :
                           (nid == NID_secp384r1) ? "P-384" : "secp256k1";
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0);
  BIGNUM* priv_bn = BN_bin2bn(private_key, static_cast<int>(priv_size), nullptr);
  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_bn);

  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* priv_pkey = nullptr;
  EVP_PKEY_fromdata_init(kctx);
  EVP_PKEY_fromdata(kctx, &priv_pkey, EVP_PKEY_KEYPAIR, params);
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(priv_bn);

  // Build public key EVP_PKEY
  bld = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0);
  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, public_key, public_key_size);
  params = OSSL_PARAM_BLD_to_param(bld);
  kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pub_pkey = nullptr;
  EVP_PKEY_fromdata_init(kctx);
  EVP_PKEY_fromdata(kctx, &pub_pkey, EVP_PKEY_PUBLIC_KEY, params);
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);

  if (!priv_pkey || !pub_pkey) {
    EVP_PKEY_free(priv_pkey);
    EVP_PKEY_free(pub_pkey);
    return false;
  }

  EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new(priv_pkey, nullptr);
  bool ok = false;
  if (dctx && EVP_PKEY_derive_init(dctx) > 0 &&
      EVP_PKEY_derive_set_peer(dctx, pub_pkey) > 0) {
    size_t secret_len = 0;
    EVP_PKEY_derive(dctx, nullptr, &secret_len);
    std::vector<uint8_t> raw_secret(secret_len);
    if (EVP_PKEY_derive(dctx, raw_secret.data(), &secret_len) > 0) {
      // Hash to 32 bytes
      Sha256Hash(raw_secret.data(), secret_len, shared_secret);
      ok = true;
    }
    SecureClearVector(raw_secret);
  }

  EVP_PKEY_CTX_free(dctx);
  EVP_PKEY_free(priv_pkey);
  EVP_PKEY_free(pub_pkey);
  return ok;
}

KeyPair P256GenerateKeyPair() {
  return ECGenerateKeyPair(NID_X9_62_prime256v1, kP256PrivateKeySize, kP256PublicKeySize);
}

bool P256SharedSecret(const uint8_t* private_key,
                      const uint8_t* public_key, size_t public_key_size,
                      uint8_t* shared_secret) {
  return ECSharedSecret(NID_X9_62_prime256v1, private_key, kP256PrivateKeySize,
                        public_key, public_key_size, shared_secret);
}

KeyPair P384GenerateKeyPair() {
  return ECGenerateKeyPair(NID_secp384r1, kP384PrivateKeySize, kP384PublicKeySize);
}

bool P384SharedSecret(const uint8_t* private_key,
                      const uint8_t* public_key, size_t public_key_size,
                      uint8_t* shared_secret) {
  return ECSharedSecret(NID_secp384r1, private_key, kP384PrivateKeySize,
                        public_key, public_key_size, shared_secret);
}

KeyPair Secp256k1GenerateKeyPair() {
  return ECGenerateKeyPair(NID_secp256k1, kSecp256k1PrivateKeySize, kSecp256k1PublicKeySize);
}

bool Secp256k1SharedSecret(const uint8_t* private_key,
                           const uint8_t* public_key, size_t public_key_size,
                           uint8_t* shared_secret) {
  return ECSharedSecret(NID_secp256k1, private_key, kSecp256k1PrivateKeySize,
                        public_key, public_key_size, shared_secret);
}

// --- Signatures ---

static Signature ECSign(int nid, const uint8_t* private_key, size_t priv_size,
                        const uint8_t* data, size_t data_size,
                        size_t sig_size) {
  Signature sig;
  // Build private key
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  const char* group_name = (nid == NID_X9_62_prime256v1) ? "P-256" :
                           (nid == NID_secp384r1) ? "P-384" : "secp256k1";
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0);
  BIGNUM* priv_bn = BN_bin2bn(private_key, static_cast<int>(priv_size), nullptr);
  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_bn);
  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_fromdata_init(kctx);
  EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_KEYPAIR, params);
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  BN_free(priv_bn);
  if (!pkey) return sig;

  EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
  if (EVP_DigestSignInit(mdctx, nullptr, EVP_sha256(), nullptr, pkey) > 0) {
    size_t siglen = 0;
    EVP_DigestSign(mdctx, nullptr, &siglen, data, data_size);
    std::vector<uint8_t> der_sig(siglen);
    if (EVP_DigestSign(mdctx, der_sig.data(), &siglen, data, data_size) > 0) {
      // Convert DER to raw r||s
      const uint8_t* p = der_sig.data();
      ECDSA_SIG* ecdsa_sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(siglen));
      if (ecdsa_sig) {
        const BIGNUM* r = nullptr;
        const BIGNUM* s = nullptr;
        ECDSA_SIG_get0(ecdsa_sig, &r, &s);
        size_t half = sig_size / 2;
        sig.data.resize(sig_size);
        BN_bn2binpad(r, sig.data.data(), static_cast<int>(half));
        BN_bn2binpad(s, sig.data.data() + half, static_cast<int>(half));
        ECDSA_SIG_free(ecdsa_sig);
      }
    }
  }
  EVP_MD_CTX_free(mdctx);
  EVP_PKEY_free(pkey);
  return sig;
}

static bool ECVerify(int nid, const uint8_t* public_key, size_t public_key_size,
                     const uint8_t* data, size_t data_size,
                     const uint8_t* signature, size_t signature_size) {
  // Build public key
  OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
  const char* group_name = (nid == NID_X9_62_prime256v1) ? "P-256" :
                           (nid == NID_secp384r1) ? "P-384" : "secp256k1";
  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0);
  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, public_key, public_key_size);
  OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
  EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_fromdata_init(kctx);
  EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
  EVP_PKEY_CTX_free(kctx);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(bld);
  if (!pkey) return false;

  // Convert raw r||s to DER
  size_t half = signature_size / 2;
  BIGNUM* r = BN_bin2bn(signature, static_cast<int>(half), nullptr);
  BIGNUM* s = BN_bin2bn(signature + half, static_cast<int>(half), nullptr);
  ECDSA_SIG* ecdsa_sig = ECDSA_SIG_new();
  ECDSA_SIG_set0(ecdsa_sig, r, s);
  int der_len = i2d_ECDSA_SIG(ecdsa_sig, nullptr);
  std::vector<uint8_t> der_sig(der_len);
  uint8_t* p = der_sig.data();
  i2d_ECDSA_SIG(ecdsa_sig, &p);
  ECDSA_SIG_free(ecdsa_sig);

  EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
  bool ok = false;
  if (EVP_DigestVerifyInit(mdctx, nullptr, EVP_sha256(), nullptr, pkey) > 0) {
    ok = EVP_DigestVerify(mdctx, der_sig.data(), der_len, data, data_size) == 1;
  }
  EVP_MD_CTX_free(mdctx);
  EVP_PKEY_free(pkey);
  return ok;
}

Signature Secp256k1Sign(const uint8_t* private_key,
                        const uint8_t* data, size_t data_size) {
  auto sig = ECSign(NID_secp256k1, private_key, kSecp256k1PrivateKeySize,
                    data, data_size, kSecp256k1SignatureSize);
  sig.algorithm = SignatureAlgorithm::Secp256k1_ECDSA;
  return sig;
}

bool Secp256k1Verify(const uint8_t* public_key, size_t public_key_size,
                     const uint8_t* data, size_t data_size,
                     const uint8_t* signature, size_t signature_size) {
  return ECVerify(NID_secp256k1, public_key, public_key_size, data, data_size,
                  signature, signature_size);
}

Signature P256Sign(const uint8_t* private_key,
                   const uint8_t* data, size_t data_size) {
  auto sig = ECSign(NID_X9_62_prime256v1, private_key, kP256PrivateKeySize,
                    data, data_size, kP256SignatureSize);
  sig.algorithm = SignatureAlgorithm::P256_ECDSA;
  return sig;
}

bool P256Verify(const uint8_t* public_key, size_t public_key_size,
                const uint8_t* data, size_t data_size,
                const uint8_t* signature, size_t signature_size) {
  return ECVerify(NID_X9_62_prime256v1, public_key, public_key_size,
                  data, data_size, signature, signature_size);
}

Signature P384Sign(const uint8_t* private_key,
                   const uint8_t* data, size_t data_size) {
  auto sig = ECSign(NID_secp384r1, private_key, kP384PrivateKeySize,
                    data, data_size, kP384SignatureSize);
  sig.algorithm = SignatureAlgorithm::P384_ECDSA;
  return sig;
}

bool P384Verify(const uint8_t* public_key, size_t public_key_size,
                const uint8_t* data, size_t data_size,
                const uint8_t* signature, size_t signature_size) {
  return ECVerify(NID_secp384r1, public_key, public_key_size,
                  data, data_size, signature, signature_size);
}

// --- Ed25519 ---

Signature Ed25519Sign(const uint8_t* private_key,
                      const uint8_t* data, size_t data_size) {
  Signature sig;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                  private_key, 32);
  if (!pkey) return sig;

  EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
  if (EVP_DigestSignInit(mdctx, nullptr, nullptr, nullptr, pkey) > 0) {
    size_t siglen = kEd25519SignatureSize;
    sig.data.resize(siglen);
    if (EVP_DigestSign(mdctx, sig.data.data(), &siglen, data, data_size) <= 0) {
      sig.data.clear();
    }
  }
  EVP_MD_CTX_free(mdctx);
  EVP_PKEY_free(pkey);
  sig.algorithm = SignatureAlgorithm::Ed25519;
  return sig;
}

bool Ed25519Verify(const uint8_t* public_key,
                   const uint8_t* data, size_t data_size,
                   const uint8_t* signature) {
  EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                                 public_key, kEd25519PublicKeySize);
  if (!pkey) return false;

  EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
  bool ok = false;
  if (EVP_DigestVerifyInit(mdctx, nullptr, nullptr, nullptr, pkey) > 0) {
    ok = EVP_DigestVerify(mdctx, signature, kEd25519SignatureSize,
                          data, data_size) == 1;
  }
  EVP_MD_CTX_free(mdctx);
  EVP_PKEY_free(pkey);
  return ok;
}

// --- Generic dispatch ---

KeyPair GenerateKeyPair(KeyExchangeAlgorithm algorithm) {
  switch (algorithm) {
    case KeyExchangeAlgorithm::X25519: return X25519GenerateKeyPair();
    case KeyExchangeAlgorithm::Secp256k1: return Secp256k1GenerateKeyPair();
    case KeyExchangeAlgorithm::P256: return P256GenerateKeyPair();
    case KeyExchangeAlgorithm::P384: return P384GenerateKeyPair();
    case KeyExchangeAlgorithm::X25519_MLKEM768:
    case KeyExchangeAlgorithm::MLKEM768:
    case KeyExchangeAlgorithm::MLKEM1024:
      return KemGenerateKeyPair(algorithm);
    default: return {};
  }
}

bool ComputeSharedSecret(KeyExchangeAlgorithm algorithm,
                         const uint8_t* private_key, size_t /*private_key_size*/,
                         const uint8_t* public_key, size_t public_key_size,
                         uint8_t* shared_secret) {
  switch (algorithm) {
    case KeyExchangeAlgorithm::X25519:
      return X25519SharedSecret(private_key, public_key, shared_secret);
    case KeyExchangeAlgorithm::Secp256k1:
      return Secp256k1SharedSecret(private_key, public_key, public_key_size, shared_secret);
    case KeyExchangeAlgorithm::P256:
      return P256SharedSecret(private_key, public_key, public_key_size, shared_secret);
    case KeyExchangeAlgorithm::P384:
      return P384SharedSecret(private_key, public_key, public_key_size, shared_secret);
    default: return false;
  }
}

KeyPair GenerateSigningKeyPair(SignatureAlgorithm algorithm) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519: {
      KeyPair kp;
      EVP_PKEY* pkey = nullptr;
      EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
      if (pctx && EVP_PKEY_keygen_init(pctx) > 0 && EVP_PKEY_keygen(pctx, &pkey) > 0) {
        size_t priv_len = 32, pub_len = 32;
        std::vector<uint8_t> seed(32);
        EVP_PKEY_get_raw_private_key(pkey, seed.data(), &priv_len);
        kp.public_key.resize(pub_len);
        EVP_PKEY_get_raw_public_key(pkey, kp.public_key.data(), &pub_len);
        // Ed25519 private key = seed || public key (64 bytes)
        kp.private_key.resize(kEd25519PrivateKeySize);
        memcpy(kp.private_key.data(), seed.data(), 32);
        memcpy(kp.private_key.data() + 32, kp.public_key.data(), 32);
        SecureClearVector(seed);
      }
      EVP_PKEY_CTX_free(pctx);
      EVP_PKEY_free(pkey);
      return kp;
    }
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1GenerateKeyPair();
    case SignatureAlgorithm::P256_ECDSA:
      return P256GenerateKeyPair();
    case SignatureAlgorithm::P384_ECDSA:
      return P384GenerateKeyPair();
    default: return {};
  }
}

Signature Sign(SignatureAlgorithm algorithm,
               const uint8_t* private_key, size_t /*private_key_size*/,
               const uint8_t* data, size_t data_size) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519:
      return Ed25519Sign(private_key, data, data_size);
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1Sign(private_key, data, data_size);
    case SignatureAlgorithm::P256_ECDSA:
      return P256Sign(private_key, data, data_size);
    case SignatureAlgorithm::P384_ECDSA:
      return P384Sign(private_key, data, data_size);
    default: return {};
  }
}

bool Verify(SignatureAlgorithm algorithm,
            const uint8_t* public_key, size_t public_key_size,
            const uint8_t* data, size_t data_size,
            const uint8_t* signature, size_t signature_size) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519:
      return Ed25519Verify(public_key, data, data_size, signature);
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    case SignatureAlgorithm::P256_ECDSA:
      return P256Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    case SignatureAlgorithm::P384_ECDSA:
      return P384Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    default: return false;
  }
}

// =============================================================================
// SDS ENC 1.0.3 primitives (OpenSSL 3.5): SHA3, SHAKE256, HKDF-SHA384,
// AES-256-GCM, and OpenSSL's FIPS 203 ML-KEM
// =============================================================================

static bool DigestOneShot(const EVP_MD* md, const uint8_t* data, size_t size,
                          uint8_t* out, size_t out_size, bool xof) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  if (!ctx) return false;
  bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
            EVP_DigestUpdate(ctx, data, size) == 1;
  if (ok) {
    if (xof) {
      ok = EVP_DigestFinalXOF(ctx, out, out_size) == 1;
    } else {
      unsigned int len = 0;
      ok = EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == out_size;
    }
  }
  EVP_MD_CTX_free(ctx);
  return ok;
}

bool Sha3_256Hash(const uint8_t* data, size_t size, uint8_t* hash) {
  if ((!data && size) || !hash) return false;
  return DigestOneShot(EVP_sha3_256(), data, size, hash, kSha3_256Size, false);
}

bool Shake256(const uint8_t* data, size_t size, uint8_t* out, size_t out_size) {
  if ((!data && size) || !out || out_size == 0) return false;
  return DigestOneShot(EVP_shake256(), data, size, out, out_size, true);
}

bool HKDFSha384(const uint8_t* ikm, size_t ikm_size, const uint8_t* salt,
                size_t salt_size, const uint8_t* info, size_t info_size,
                uint8_t* okm, size_t okm_size) {
  if (!ikm || !okm || okm_size == 0 || okm_size > 255 * kSha384Size) {
    return false;
  }
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  if (!pctx) return false;
  bool ok =
      EVP_PKEY_derive_init(pctx) > 0 &&
      EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha384()) > 0 &&
      EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, static_cast<int>(ikm_size)) > 0;
  if (ok && salt && salt_size > 0) {
    ok = EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, static_cast<int>(salt_size)) >
         0;
  }
  if (ok && info && info_size > 0) {
    ok = EVP_PKEY_CTX_add1_hkdf_info(pctx, info, static_cast<int>(info_size)) >
         0;
  }
  size_t outlen = okm_size;
  ok = ok && EVP_PKEY_derive(pctx, okm, &outlen) > 0 && outlen == okm_size;
  EVP_PKEY_CTX_free(pctx);
  return ok;
}

static bool AesGcm(bool encrypt, const uint8_t* key, const uint8_t* nonce,
                   const uint8_t* aad, size_t aad_size, uint8_t* data,
                   size_t size, uint8_t* tag) {
  if (!key || !nonce || !tag || (!data && size) || (!aad && aad_size)) {
    return false;
  }
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;
  std::vector<uint8_t> out(size);
  int len = 0;
  bool ok =
      (encrypt ? EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr,
                                    nullptr)
               : EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr,
                                    nullptr)) == 1 &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kAESGCMNonceSize), nullptr) == 1 &&
      (encrypt ? EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce)
               : EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce)) == 1;
  if (ok && aad_size) {
    ok = (encrypt ? EVP_EncryptUpdate(ctx, nullptr, &len, aad,
                                      static_cast<int>(aad_size))
                  : EVP_DecryptUpdate(ctx, nullptr, &len, aad,
                                      static_cast<int>(aad_size))) == 1;
  }
  if (ok && size) {
    ok = (encrypt ? EVP_EncryptUpdate(ctx, out.data(), &len, data,
                                      static_cast<int>(size))
                  : EVP_DecryptUpdate(ctx, out.data(), &len, data,
                                      static_cast<int>(size))) == 1;
  }
  if (ok && !encrypt) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                             static_cast<int>(kAESGCMTagSize), tag) == 1;
  }
  int final_len = 0;
  if (ok) {
    ok =
        (encrypt ? EVP_EncryptFinal_ex(ctx, out.data() + len, &final_len)
                 : EVP_DecryptFinal_ex(ctx, out.data() + len, &final_len)) == 1;
  }
  if (ok && encrypt) {
    ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                             static_cast<int>(kAESGCMTagSize), tag) == 1;
  }
  EVP_CIPHER_CTX_free(ctx);
  if (ok && size) memcpy(data, out.data(), size);
  SecureClearVector(out);
  return ok;
}

bool AesGcmEncrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size, uint8_t* tag) {
  return AesGcm(true, key, nonce, aad, aad_size, data, size, tag);
}

bool AesGcmDecrypt(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad,
                   size_t aad_size, uint8_t* data, size_t size,
                   const uint8_t* tag) {
  uint8_t t[kAESGCMTagSize];
  if (!tag) return false;
  memcpy(t, tag, kAESGCMTagSize);
  return AesGcm(false, key, nonce, aad, aad_size, data, size, t);
}

namespace internal {

bool RandomBytes(uint8_t* out, size_t size) {
  if (!out) return false;
  return size == 0 || RAND_bytes(out, static_cast<int>(size)) == 1;
}

bool X25519PublicFromPrivate(const uint8_t* private_key, uint8_t* public_key) {
  if (!private_key || !public_key) return false;
  EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(
      EVP_PKEY_X25519, nullptr, private_key, kX25519PrivateKeySize);
  if (!priv) return false;
  size_t len = kX25519PublicKeySize;
  const bool ok = EVP_PKEY_get_raw_public_key(priv, public_key, &len) == 1 &&
                  len == kX25519PublicKeySize;
  EVP_PKEY_free(priv);
  return ok;
}

static const char* MlKemName(int level) {
  return level == 768 ? "ML-KEM-768" : level == 1024 ? "ML-KEM-1024" : nullptr;
}

// The ML-KEM key of a 64-byte seed d || z (OSSL_PKEY_PARAM_ML_KEM_SEED).
static EVP_PKEY* MlKemKeyFromSeed(int level, const uint8_t* seed) {
  const char* name = MlKemName(level);
  if (!name || !seed) return nullptr;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr);
  if (!ctx) return nullptr;
  EVP_PKEY* pkey = nullptr;
  OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(
                             OSSL_PKEY_PARAM_ML_KEM_SEED,
                             const_cast<uint8_t*>(seed), kMLKEMSeedSize),
                         OSSL_PARAM_construct_end()};
  if (EVP_PKEY_keygen_init(ctx) <= 0 ||
      EVP_PKEY_CTX_set_params(ctx, params) <= 0 ||
      EVP_PKEY_generate(ctx, &pkey) <= 0) {
    pkey = nullptr;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

bool MlKemPublicKeyFromSeed(int level, const uint8_t* seed,
                            uint8_t* public_key) {
  if (!public_key) return false;
  EVP_PKEY* pkey = MlKemKeyFromSeed(level, seed);
  if (!pkey) return false;
  const size_t expected =
      level == 768 ? kMLKEM768PublicKeySize : kMLKEM1024PublicKeySize;
  size_t len = expected;
  const bool ok = EVP_PKEY_get_raw_public_key(pkey, public_key, &len) == 1 &&
                  len == expected;
  EVP_PKEY_free(pkey);
  return ok;
}

bool MlKemEncapsulate(int level, const uint8_t* public_key,
                      const uint8_t* message, uint8_t* ciphertext,
                      uint8_t* shared_secret) {
  const char* name = MlKemName(level);
  if (!name || !public_key || !message || !ciphertext || !shared_secret) {
    return false;
  }
  const size_t pk_size =
      level == 768 ? kMLKEM768PublicKeySize : kMLKEM1024PublicKeySize;
  const size_t ct_size =
      level == 768 ? kMLKEM768CiphertextSize : kMLKEM1024CiphertextSize;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key_ex(nullptr, name, nullptr,
                                                  public_key, pk_size);
  if (!pkey) return false;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
  // OSSL_KEM_PARAM_IKME: the FIPS 203 encapsulation message m.
  OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(
                             OSSL_KEM_PARAM_IKME, const_cast<uint8_t*>(message),
                             kMLKEMEncapsulationRandomSize),
                         OSSL_PARAM_construct_end()};
  size_t ct_len = ct_size, ss_len = kMLKEMSharedSecretSize;
  const bool ok = ctx && EVP_PKEY_encapsulate_init(ctx, params) > 0 &&
                  EVP_PKEY_encapsulate(ctx, ciphertext, &ct_len, shared_secret,
                                       &ss_len) > 0 &&
                  ct_len == ct_size && ss_len == kMLKEMSharedSecretSize;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return ok;
}

bool MlKemDecapsulate(int level, const uint8_t* seed, const uint8_t* ciphertext,
                      uint8_t* shared_secret) {
  if (!ciphertext || !shared_secret) return false;
  EVP_PKEY* pkey = MlKemKeyFromSeed(level, seed);
  if (!pkey) return false;
  const size_t ct_size =
      level == 768 ? kMLKEM768CiphertextSize : kMLKEM1024CiphertextSize;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
  size_t ss_len = kMLKEMSharedSecretSize;
  const bool ok = ctx && EVP_PKEY_decapsulate_init(ctx, nullptr) > 0 &&
                  EVP_PKEY_decapsulate(ctx, shared_secret, &ss_len, ciphertext,
                                       ct_size) > 0 &&
                  ss_len == kMLKEMSharedSecretSize;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return ok;
}

}  // namespace internal

#else  // !FLATBUFFERS_USE_CRYPTOPP && !FLATBUFFERS_USE_OPENSSL

// =============================================================================
// Portable fallback (neither Crypto++ nor OpenSSL)
// =============================================================================
// The symmetric primitives are implemented here and produce the same bytes as
// the Crypto++ and OpenSSL backends:
//   SHA-256      FIPS 180-4
//   HMAC-SHA256  RFC 2104 (checked against RFC 4231)
//   HKDF-SHA256  RFC 5869
//   AES-256, AES-256-CTR  FIPS 197, SP 800-38A (128-bit big-endian counter)
// so field keys, IVs, format-3 buffer keys and ciphertext are interchangeable
// between backends (tests/encryption_test.cpp checks the published vectors
// and a cross-backend digest in every backend).
//
// Asymmetric operations (X25519, secp256k1, P-256, P-384, Ed25519) are not
// implemented. They refuse with an error: an empty key pair or signature, or
// false. This backend has no random number generator.
//
// The AES here uses table lookups and is not constant-time against an
// attacker who shares the data cache; use a Crypto++ or OpenSSL build where
// that matters.

static void RefuseFallback(const char* operation) {
  fprintf(stderr,
          "[flatbuffers] ERROR: %s requires the Crypto++ or OpenSSL backend "
          "(FLATBUFFERS_USE_CRYPTOPP or FLATBUFFERS_USE_OPENSSL); this build "
          "has neither\n",
          operation);
}

namespace {

// --- SHA-256 (FIPS 180-4) ---------------------------------------------------

const uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

const size_t kSha256BlockSize = 64;
const size_t kSha256DigestSize = 32;

struct Sha256Ctx {
  uint32_t h[8];
  uint64_t total;  // bytes hashed so far
  uint8_t block[kSha256BlockSize];
  size_t used;  // bytes in `block`
};

inline uint32_t Rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}

inline uint32_t LoadBE32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) |
         (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void StoreBE32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24);
  p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);
  p[3] = static_cast<uint8_t>(v);
}

void Sha256Compress(uint32_t* h, const uint8_t* block) {
  uint32_t w[64];
  for (int i = 0; i < 16; i++) w[i] = LoadBE32(block + 4 * i);
  for (int i = 16; i < 64; i++) {
    const uint32_t s0 =
        Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const uint32_t s1 =
        Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
  uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++) {
    const uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
    const uint32_t ch = (e & f) ^ (~e & g);
    const uint32_t t1 = hh + S1 + ch + kSha256K[i] + w[i];
    const uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t t2 = S0 + maj;
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
  SecureClear(w, sizeof(w));
}

void Sha256Init(Sha256Ctx* ctx) {
  static const uint32_t kInit[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372,
                                    0xa54ff53a, 0x510e527f, 0x9b05688c,
                                    0x1f83d9ab, 0x5be0cd19};
  memcpy(ctx->h, kInit, sizeof(kInit));
  ctx->total = 0;
  ctx->used = 0;
}

void Sha256Update(Sha256Ctx* ctx, const uint8_t* data, size_t size) {
  if (size == 0) return;
  ctx->total += size;
  if (ctx->used > 0) {
    const size_t take = std::min(kSha256BlockSize - ctx->used, size);
    memcpy(ctx->block + ctx->used, data, take);
    ctx->used += take;
    data += take;
    size -= take;
    if (ctx->used < kSha256BlockSize) return;
    Sha256Compress(ctx->h, ctx->block);
    ctx->used = 0;
  }
  while (size >= kSha256BlockSize) {
    Sha256Compress(ctx->h, data);
    data += kSha256BlockSize;
    size -= kSha256BlockSize;
  }
  if (size > 0) {
    memcpy(ctx->block, data, size);
    ctx->used = size;
  }
}

// Writes the digest and clears the context.
void Sha256Final(Sha256Ctx* ctx, uint8_t* digest) {
  const uint64_t bits = ctx->total * 8;
  ctx->block[ctx->used++] = 0x80;
  if (ctx->used > kSha256BlockSize - 8) {
    memset(ctx->block + ctx->used, 0, kSha256BlockSize - ctx->used);
    Sha256Compress(ctx->h, ctx->block);
    ctx->used = 0;
  }
  memset(ctx->block + ctx->used, 0, kSha256BlockSize - 8 - ctx->used);
  StoreBE32(ctx->block + 56, static_cast<uint32_t>(bits >> 32));
  StoreBE32(ctx->block + 60, static_cast<uint32_t>(bits));
  Sha256Compress(ctx->h, ctx->block);
  for (int i = 0; i < 8; i++) StoreBE32(digest + 4 * i, ctx->h[i]);
  SecureClear(ctx, sizeof(*ctx));
}

// --- HMAC-SHA256 (RFC 2104) -------------------------------------------------

struct HmacSha256Ctx {
  Sha256Ctx inner;
  Sha256Ctx outer;
};

void HmacSha256Init(HmacSha256Ctx* ctx, const uint8_t* key, size_t key_size) {
  uint8_t k0[kSha256BlockSize];
  memset(k0, 0, sizeof(k0));
  if (key_size > kSha256BlockSize) {
    Sha256Ctx hash;
    Sha256Init(&hash);
    Sha256Update(&hash, key, key_size);
    Sha256Final(&hash, k0);
  } else if (key_size > 0) {
    memcpy(k0, key, key_size);
  }
  uint8_t pad[kSha256BlockSize];
  for (size_t i = 0; i < kSha256BlockSize; i++) {
    pad[i] = static_cast<uint8_t>(k0[i] ^ 0x36);
  }
  Sha256Init(&ctx->inner);
  Sha256Update(&ctx->inner, pad, sizeof(pad));
  for (size_t i = 0; i < kSha256BlockSize; i++) {
    pad[i] = static_cast<uint8_t>(k0[i] ^ 0x5c);
  }
  Sha256Init(&ctx->outer);
  Sha256Update(&ctx->outer, pad, sizeof(pad));
  SecureClear(k0, sizeof(k0));
  SecureClear(pad, sizeof(pad));
}

void HmacSha256Update(HmacSha256Ctx* ctx, const uint8_t* data, size_t size) {
  Sha256Update(&ctx->inner, data, size);
}

// Writes the MAC and clears the context.
void HmacSha256Final(HmacSha256Ctx* ctx, uint8_t* mac) {
  uint8_t inner_digest[kSha256DigestSize];
  Sha256Final(&ctx->inner, inner_digest);
  Sha256Update(&ctx->outer, inner_digest, sizeof(inner_digest));
  Sha256Final(&ctx->outer, mac);
  SecureClear(inner_digest, sizeof(inner_digest));
}

// --- AES-256 (FIPS 197) -----------------------------------------------------

const uint8_t kAesSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

const uint8_t kAesRcon[8] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};

const size_t kAes256RoundKeysSize = 240;  // 15 round keys of 16 bytes

// Multiplication by 2 in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
inline uint8_t XTime(uint8_t a) {
  return static_cast<uint8_t>((a << 1) ^ ((a >> 7) * 0x1b));
}

inline uint8_t MixByte(uint8_t a, uint8_t next, uint8_t all) {
  return static_cast<uint8_t>(a ^ all ^ XTime(static_cast<uint8_t>(a ^ next)));
}

void Aes256ExpandKey(const uint8_t* key, uint8_t* round_keys) {
  memcpy(round_keys, key, 32);
  uint8_t temp[4];
  for (int i = 8; i < 60; i++) {
    memcpy(temp, round_keys + (i - 1) * 4, 4);
    if (i % 8 == 0) {
      const uint8_t t = temp[0];
      temp[0] = static_cast<uint8_t>(kAesSbox[temp[1]] ^ kAesRcon[i / 8]);
      temp[1] = kAesSbox[temp[2]];
      temp[2] = kAesSbox[temp[3]];
      temp[3] = kAesSbox[t];
    } else if (i % 8 == 4) {
      for (int j = 0; j < 4; j++) temp[j] = kAesSbox[temp[j]];
    }
    for (int j = 0; j < 4; j++) {
      round_keys[i * 4 + j] =
          static_cast<uint8_t>(round_keys[(i - 8) * 4 + j] ^ temp[j]);
    }
  }
  SecureClear(temp, sizeof(temp));
}

// The state is column-major: state[4 * c + r] is row r of column c.
void Aes256EncryptBlock(const uint8_t* round_keys, const uint8_t* input,
                        uint8_t* output) {
  uint8_t s[16];
  for (int i = 0; i < 16; i++) {
    s[i] = static_cast<uint8_t>(input[i] ^ round_keys[i]);
  }
  for (int round = 1; round <= 14; round++) {
    uint8_t t[16];
    // SubBytes and ShiftRows: row r rotates left by r columns.
    for (int c = 0; c < 4; c++) {
      for (int r = 0; r < 4; r++) {
        t[4 * c + r] = kAesSbox[s[4 * ((c + r) % 4) + r]];
      }
    }
    if (round < 14) {
      for (int c = 0; c < 4; c++) {
        const uint8_t a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2],
                      a3 = t[4 * c + 3];
        // MixColumns: b_r = a_r ^ (a0 ^ a1 ^ a2 ^ a3) ^ 2 * (a_r ^ a_{r+1}).
        const uint8_t all = static_cast<uint8_t>(a0 ^ a1 ^ a2 ^ a3);
        s[4 * c] = MixByte(a0, a1, all);
        s[4 * c + 1] = MixByte(a1, a2, all);
        s[4 * c + 2] = MixByte(a2, a3, all);
        s[4 * c + 3] = MixByte(a3, a0, all);
      }
    } else {
      memcpy(s, t, sizeof(s));
    }
    for (int i = 0; i < 16; i++) {
      s[i] = static_cast<uint8_t>(s[i] ^ round_keys[round * 16 + i]);
    }
    SecureClear(t, sizeof(t));
  }
  memcpy(output, s, 16);
  SecureClear(s, sizeof(s));
}

// out = in XOR the AES-256-CTR key stream (the key stream itself when `in` is
// null); `in` may equal `out`. The counter block starts at `iv` and increments
// as one 128-bit big-endian integer, as in Crypto++'s CTR_Mode and OpenSSL's
// EVP_aes_256_ctr.
void Aes256CtrXor(const uint8_t* key, const uint8_t* iv, const uint8_t* in,
                  uint8_t* out, size_t size) {
  uint8_t round_keys[kAes256RoundKeysSize];
  Aes256ExpandKey(key, round_keys);
  uint8_t counter[16];
  uint8_t block[16];
  memcpy(counter, iv, 16);
  size_t offset = 0;
  while (offset < size) {
    Aes256EncryptBlock(round_keys, counter, block);
    const size_t n = std::min(static_cast<size_t>(16), size - offset);
    for (size_t i = 0; i < n; i++) {
      const uint8_t plain = in ? in[offset + i] : 0;
      out[offset + i] = static_cast<uint8_t>(plain ^ block[i]);
    }
    offset += n;
    for (int i = 15; i >= 0; i--) {
      if (++counter[i] != 0) break;
    }
  }
  SecureClear(round_keys, sizeof(round_keys));
  SecureClear(counter, sizeof(counter));
  SecureClear(block, sizeof(block));
}

}  // namespace

namespace internal {

void AESEncryptBlock(const uint8_t* key, const uint8_t* input,
                     uint8_t* output) {
  uint8_t round_keys[kAes256RoundKeysSize];
  Aes256ExpandKey(key, round_keys);
  Aes256EncryptBlock(round_keys, input, output);
  SecureClear(round_keys, sizeof(round_keys));
}

void AESCTRKeystream(const uint8_t* key, const uint8_t* nonce,
                     uint8_t* keystream, size_t length) {
  Aes256CtrXor(key, nonce, nullptr, keystream, length);
}

// HKDF-SHA256 with no salt, as in the Crypto++ and OpenSSL backends.
void DeriveKey(const uint8_t* master_key, size_t master_key_size,
               const uint8_t* info, size_t info_size,
               uint8_t* out_key, size_t out_key_size) {
  HKDF(master_key, master_key_size, nullptr, 0, info, info_size, out_key,
       out_key_size);
}

}  // namespace internal

void Sha256Hash(const uint8_t* data, size_t size, uint8_t* hash) {
  if (!hash) return;
  if (!data && size > 0) {
    memset(hash, 0, kSha256DigestSize);
    fprintf(stderr, "[flatbuffers] ERROR: SHA-256 of a null pointer\n");
    return;
  }
  Sha256Ctx ctx;
  Sha256Init(&ctx);
  Sha256Update(&ctx, data, size);
  Sha256Final(&ctx, hash);
}

void HKDF(const uint8_t* ikm, size_t ikm_size,
          const uint8_t* salt, size_t salt_size,
          const uint8_t* info, size_t info_size,
          uint8_t* okm, size_t okm_size) {
  if (!okm || okm_size == 0) return;
  // RFC 5869: at most 255 blocks of output.
  if ((!ikm && ikm_size > 0) || (!salt && salt_size > 0) ||
      (!info && info_size > 0) || okm_size > 255 * kSha256DigestSize) {
    memset(okm, 0, okm_size);
    fprintf(stderr,
            "[flatbuffers] ERROR: HKDF-SHA256 refused: null input or more "
            "than 8160 output bytes\n");
    return;
  }
  // Extract. No salt is HashLen zero bytes (RFC 5869 2.2), which HMAC pads
  // to the same key as an empty one.
  uint8_t prk[kSha256DigestSize];
  HmacSha256Ctx hmac;
  HmacSha256Init(&hmac, salt, salt_size);
  HmacSha256Update(&hmac, ikm, ikm_size);
  HmacSha256Final(&hmac, prk);
  // Expand: T(i) = HMAC(PRK, T(i-1) || info || i).
  uint8_t t[kSha256DigestSize] = {0};
  size_t t_size = 0;
  uint8_t counter = 1;
  size_t done = 0;
  while (done < okm_size) {
    HmacSha256Init(&hmac, prk, sizeof(prk));
    HmacSha256Update(&hmac, t, t_size);
    HmacSha256Update(&hmac, info, info_size);
    HmacSha256Update(&hmac, &counter, 1);
    HmacSha256Final(&hmac, t);
    t_size = sizeof(t);
    const size_t n = std::min(sizeof(t), okm_size - done);
    memcpy(okm + done, t, n);
    done += n;
    counter++;
  }
  SecureClear(prk, sizeof(prk));
  SecureClear(t, sizeof(t));
}

void DeriveSymmetricKey(
    const uint8_t* shared_secret, size_t shared_secret_size,
    const uint8_t* context, size_t context_size,
    uint8_t* key,
    const uint8_t* salt, size_t salt_size) {
  HKDF(shared_secret, shared_secret_size, salt, salt_size, context,
       context_size, key, kEncryptionKeySize);
}

void HMACSha256(const uint8_t* key, size_t key_size,
                const uint8_t* data, size_t data_size,
                uint8_t* mac) {
  if (!mac) return;
  if ((!key && key_size > 0) || (!data && data_size > 0)) {
    memset(mac, 0, kSha256DigestSize);
    fprintf(stderr, "[flatbuffers] ERROR: HMAC-SHA256 of a null pointer\n");
    return;
  }
  HmacSha256Ctx ctx;
  HmacSha256Init(&ctx, key, key_size);
  HmacSha256Update(&ctx, data, data_size);
  HmacSha256Final(&ctx, mac);
}

bool HMACSha256Verify(const uint8_t* key, size_t key_size, const uint8_t* data,
                      size_t data_size, const uint8_t* mac) {
  if (!mac || (!key && key_size > 0) || (!data && data_size > 0)) return false;
  uint8_t computed[kSha256DigestSize];
  HMACSha256(key, key_size, data, data_size, computed);
  // Constant-time comparison.
  uint8_t diff = 0;
  for (size_t i = 0; i < kSha256DigestSize; i++) {
    diff = static_cast<uint8_t>(diff | (computed[i] ^ mac[i]));
  }
  SecureClear(computed, sizeof(computed));
  return diff == 0;
}

void EncryptBytes(uint8_t* data, size_t size,
                  const uint8_t* key, const uint8_t* iv) {
  if (!data || size == 0 || !key || !iv) return;
  Aes256CtrXor(key, iv, data, data, size);
}

// No random number generator in this backend: nothing to seed.
void InjectEntropy(const uint8_t*, size_t) {}

// Asymmetric operations refuse: an empty key pair or signature (valid() is
// false), or false.

KeyPair X25519GenerateKeyPair() {
  RefuseFallback("X25519 key generation");
  return KeyPair{};
}

bool X25519SharedSecret(const uint8_t*, const uint8_t*, uint8_t*) {
  RefuseFallback("X25519 ECDH");
  return false;
}

KeyPair Secp256k1GenerateKeyPair() {
  RefuseFallback("secp256k1 key generation");
  return KeyPair{};
}

bool Secp256k1SharedSecret(const uint8_t*, const uint8_t*, size_t, uint8_t*) {
  RefuseFallback("secp256k1 ECDH");
  return false;
}

Signature Secp256k1Sign(const uint8_t*, const uint8_t*, size_t) {
  RefuseFallback("secp256k1 signing");
  return Signature{};
}

bool Secp256k1Verify(const uint8_t*, size_t, const uint8_t*, size_t,
                     const uint8_t*, size_t) {
  RefuseFallback("secp256k1 verification");
  return false;
}

KeyPair P256GenerateKeyPair() {
  RefuseFallback("P-256 key generation");
  return KeyPair{};
}

bool P256SharedSecret(const uint8_t*, const uint8_t*, size_t, uint8_t*) {
  RefuseFallback("P-256 ECDH");
  return false;
}

Signature P256Sign(const uint8_t*, const uint8_t*, size_t) {
  RefuseFallback("P-256 signing");
  return Signature{};
}

bool P256Verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*,
                size_t) {
  RefuseFallback("P-256 verification");
  return false;
}

KeyPair P384GenerateKeyPair() {
  RefuseFallback("P-384 key generation");
  return KeyPair{};
}

bool P384SharedSecret(const uint8_t*, const uint8_t*, size_t, uint8_t*) {
  RefuseFallback("P-384 ECDH");
  return false;
}

Signature P384Sign(const uint8_t*, const uint8_t*, size_t) {
  RefuseFallback("P-384 signing");
  return Signature{};
}

bool P384Verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*,
                size_t) {
  RefuseFallback("P-384 verification");
  return false;
}

KeyPair GenerateSigningKeyPair(SignatureAlgorithm) {
  RefuseFallback("Signing key generation");
  return KeyPair{};
}

Signature Ed25519Sign(const uint8_t*, const uint8_t*, size_t) {
  RefuseFallback("Ed25519 signing");
  return Signature{};
}

bool Ed25519Verify(const uint8_t*, const uint8_t*, size_t, const uint8_t*) {
  RefuseFallback("Ed25519 verification");
  return false;
}

// FIPS mode is an OpenSSL provider.
bool EnableFIPSMode() { return false; }
bool IsFIPSMode() { return false; }

// SDS ENC 1.0.3 primitives: none in this backend (no SHA-3, GCM or ML-KEM).
bool Sha3_256Hash(const uint8_t*, size_t, uint8_t*) {
  RefuseFallback("SHA3-256");
  return false;
}

bool Shake256(const uint8_t*, size_t, uint8_t*, size_t) {
  RefuseFallback("SHAKE256");
  return false;
}

bool HKDFSha384(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*,
                size_t, uint8_t*, size_t) {
  RefuseFallback("HKDF-SHA384");
  return false;
}

bool AesGcmEncrypt(const uint8_t*, const uint8_t*, const uint8_t*, size_t,
                   uint8_t*, size_t, uint8_t*) {
  RefuseFallback("AES-256-GCM");
  return false;
}

bool AesGcmDecrypt(const uint8_t*, const uint8_t*, const uint8_t*, size_t,
                   uint8_t*, size_t, const uint8_t*) {
  RefuseFallback("AES-256-GCM");
  return false;
}

namespace internal {
bool RandomBytes(uint8_t*, size_t) {
  RefuseFallback("Random number generation");
  return false;
}
bool X25519PublicFromPrivate(const uint8_t*, uint8_t*) {
  RefuseFallback("X25519");
  return false;
}
bool MlKemPublicKeyFromSeed(int, const uint8_t*, uint8_t*) {
  RefuseFallback("ML-KEM");
  return false;
}
bool MlKemEncapsulate(int, const uint8_t*, const uint8_t*, uint8_t*, uint8_t*) {
  RefuseFallback("ML-KEM");
  return false;
}
bool MlKemDecapsulate(int, const uint8_t*, const uint8_t*, uint8_t*) {
  RefuseFallback("ML-KEM");
  return false;
}
}  // namespace internal

#endif  // FLATBUFFERS_USE_CRYPTOPP

// =============================================================================
// Common implementations (used by both Crypto++ and fallback, but NOT OpenSSL
// which defines its own versions of these dispatch functions)
// =============================================================================
#if !defined(FLATBUFFERS_USE_OPENSSL)

KeyPair GenerateKeyPair(KeyExchangeAlgorithm algorithm) {
  switch (algorithm) {
    case KeyExchangeAlgorithm::X25519:
      return X25519GenerateKeyPair();
    case KeyExchangeAlgorithm::Secp256k1:
      return Secp256k1GenerateKeyPair();
    case KeyExchangeAlgorithm::P256:
      return P256GenerateKeyPair();
    case KeyExchangeAlgorithm::P384:
      return P384GenerateKeyPair();
    case KeyExchangeAlgorithm::X25519_MLKEM768:
    case KeyExchangeAlgorithm::MLKEM768:
    case KeyExchangeAlgorithm::MLKEM1024:
      return KemGenerateKeyPair(algorithm);
    default:
      return KeyPair{};
  }
}

bool ComputeSharedSecret(
    KeyExchangeAlgorithm algorithm,
    const uint8_t* private_key, size_t /* private_key_size */,
    const uint8_t* public_key, size_t public_key_size,
    uint8_t* shared_secret) {
  switch (algorithm) {
    case KeyExchangeAlgorithm::X25519:
      return X25519SharedSecret(private_key, public_key, shared_secret);
    case KeyExchangeAlgorithm::Secp256k1:
      return Secp256k1SharedSecret(private_key, public_key, public_key_size, shared_secret);
    case KeyExchangeAlgorithm::P256:
      return P256SharedSecret(private_key, public_key, public_key_size, shared_secret);
    case KeyExchangeAlgorithm::P384:
      return P384SharedSecret(private_key, public_key, public_key_size, shared_secret);
    default:
      return false;
  }
}

Signature Sign(
    SignatureAlgorithm algorithm,
    const uint8_t* private_key, size_t /* private_key_size */,
    const uint8_t* data, size_t data_size) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519:
      return Ed25519Sign(private_key, data, data_size);
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1Sign(private_key, data, data_size);
    case SignatureAlgorithm::P256_ECDSA:
      return P256Sign(private_key, data, data_size);
    case SignatureAlgorithm::P384_ECDSA:
      return P384Sign(private_key, data, data_size);
    default:
      return Signature{};
  }
}

bool Verify(
    SignatureAlgorithm algorithm,
    const uint8_t* public_key, size_t public_key_size,
    const uint8_t* data, size_t data_size,
    const uint8_t* signature, size_t signature_size) {
  switch (algorithm) {
    case SignatureAlgorithm::Ed25519:
      return Ed25519Verify(public_key, data, data_size, signature);
    case SignatureAlgorithm::Secp256k1_ECDSA:
      return Secp256k1Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    case SignatureAlgorithm::P256_ECDSA:
      return P256Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    case SignatureAlgorithm::P384_ECDSA:
      return P384Verify(public_key, public_key_size, data, data_size, signature, signature_size);
    default:
      return false;
  }
}

#endif  // !FLATBUFFERS_USE_OPENSSL

// =============================================================================
// Post-quantum KEMs, ENC KDFs and authenticated buffers (every backend; the
// fallback backend refuses through its primitives)
// =============================================================================

namespace {

int MlKemLevel(KeyExchangeAlgorithm algorithm) {
  switch (algorithm) {
    case KeyExchangeAlgorithm::X25519_MLKEM768:
    case KeyExchangeAlgorithm::MLKEM768:
      return 768;
    case KeyExchangeAlgorithm::MLKEM1024:
      return 1024;
    default:
      return 0;
  }
}

size_t MlKemPublicKeySize(int level) {
  return level == 768 ? kMLKEM768PublicKeySize : kMLKEM1024PublicKeySize;
}

size_t MlKemCiphertextSize(int level) {
  return level == 768 ? kMLKEM768CiphertextSize : kMLKEM1024CiphertextSize;
}

// X-Wing seed -> ML-KEM-768 seed (64) || X25519 private key (32), as Go 1.26
// crypto/hpke hybridKEM.NewPrivateKey (one SHAKE256 stream; an X25519 seed is
// never rejected, so the stream is read exactly once).
bool ExpandXWingSeed(const uint8_t* seed, uint8_t* mlkem_seed,
                     uint8_t* x25519_private) {
  uint8_t expanded[kMLKEMSeedSize + kX25519PrivateKeySize];
  if (!Shake256(seed, kX25519MLKEM768SeedSize, expanded, sizeof(expanded))) {
    return false;
  }
  memcpy(mlkem_seed, expanded, kMLKEMSeedSize);
  memcpy(x25519_private, expanded + kMLKEMSeedSize, kX25519PrivateKeySize);
  SecureClear(expanded, sizeof(expanded));
  return true;
}

EncryptionResult KemFail(const std::string& message) {
  return EncryptionResult::Error(EncryptionError::kCryptoError, message);
}

}  // namespace

bool IsKemAlgorithm(KeyExchangeAlgorithm algorithm) {
  return MlKemLevel(algorithm) != 0;
}

size_t KemPrivateKeySize(KeyExchangeAlgorithm algorithm) {
  if (algorithm == KeyExchangeAlgorithm::X25519_MLKEM768) {
    return kX25519MLKEM768SeedSize;
  }
  return IsKemAlgorithm(algorithm) ? kMLKEMSeedSize : 0;
}

size_t KemPublicKeySize(KeyExchangeAlgorithm algorithm) {
  if (algorithm == KeyExchangeAlgorithm::X25519_MLKEM768) {
    return kX25519MLKEM768PublicKeySize;
  }
  const int level = MlKemLevel(algorithm);
  return level ? MlKemPublicKeySize(level) : 0;
}

size_t KemCiphertextSize(KeyExchangeAlgorithm algorithm) {
  const int level = MlKemLevel(algorithm);
  return level ? MlKemCiphertextSize(level) : 0;
}

size_t KemEncapsulationRandomSize(KeyExchangeAlgorithm algorithm) {
  if (algorithm == KeyExchangeAlgorithm::X25519_MLKEM768) {
    return kX25519MLKEM768EncapsulationRandomSize;
  }
  return IsKemAlgorithm(algorithm) ? kMLKEMEncapsulationRandomSize : 0;
}

KeyPair KemKeyPairFromSeed(KeyExchangeAlgorithm algorithm, const uint8_t* seed,
                           size_t seed_size) {
  KeyPair kp;
  const int level = MlKemLevel(algorithm);
  if (!level || !seed || seed_size != KemPrivateKeySize(algorithm)) return kp;
  std::vector<uint8_t> public_key(KemPublicKeySize(algorithm));
  if (algorithm == KeyExchangeAlgorithm::X25519_MLKEM768) {
    uint8_t mlkem_seed[kMLKEMSeedSize];
    uint8_t x25519_private[kX25519PrivateKeySize];
    const bool ok =
        ExpandXWingSeed(seed, mlkem_seed, x25519_private) &&
        internal::X25519PublicFromPrivate(x25519_private, public_key.data()) &&
        internal::MlKemPublicKeyFromSeed(
            768, mlkem_seed, public_key.data() + kX25519PublicKeySize);
    SecureClear(mlkem_seed, sizeof(mlkem_seed));
    SecureClear(x25519_private, sizeof(x25519_private));
    if (!ok) return kp;
  } else if (!internal::MlKemPublicKeyFromSeed(level, seed,
                                               public_key.data())) {
    return kp;
  }
  kp.private_key.assign(seed, seed + seed_size);
  kp.public_key = std::move(public_key);
  return kp;
}

KeyPair KemGenerateKeyPair(KeyExchangeAlgorithm algorithm) {
  const size_t size = KemPrivateKeySize(algorithm);
  if (!size) return KeyPair{};
  std::vector<uint8_t> seed(size);
  if (!internal::RandomBytes(seed.data(), size)) return KeyPair{};
  KeyPair kp = KemKeyPairFromSeed(algorithm, seed.data(), size);
  SecureClear(seed.data(), size);
  return kp;
}

bool XWingCombiner(const uint8_t* ss_mlkem, const uint8_t* ss_x25519,
                   const uint8_t* ct_x25519, const uint8_t* pk_x25519,
                   uint8_t* shared_secret) {
  if (!ss_mlkem || !ss_x25519 || !ct_x25519 || !pk_x25519 || !shared_secret) {
    return false;
  }
  uint8_t input[32 * 4 + sizeof(kXWingLabel)];
  memcpy(input, ss_mlkem, 32);
  memcpy(input + 32, ss_x25519, 32);
  memcpy(input + 64, ct_x25519, 32);
  memcpy(input + 96, pk_x25519, 32);
  memcpy(input + 128, kXWingLabel, sizeof(kXWingLabel));
  const bool ok = Sha3_256Hash(input, sizeof(input), shared_secret);
  SecureClear(input, sizeof(input));
  return ok;
}

EncryptionResult KemEncapsulate(KeyExchangeAlgorithm algorithm,
                                const uint8_t* recipient_public_key,
                                size_t recipient_public_key_size,
                                KemEncapsulation* out,
                                const uint8_t* randomness,
                                size_t randomness_size) {
  const int level = MlKemLevel(algorithm);
  if (!level) {
    return EncryptionResult::Error(EncryptionError::kUnsupportedType,
                                   "not a KEM key exchange");
  }
  if (!out) return KemFail("no output");
  if (!recipient_public_key ||
      recipient_public_key_size != KemPublicKeySize(algorithm)) {
    return EncryptionResult::Error(
        EncryptionError::kInvalidKey,
        "recipient public key must be " +
            std::to_string(KemPublicKeySize(algorithm)) + " bytes");
  }
  const size_t random_size = KemEncapsulationRandomSize(algorithm);
  std::vector<uint8_t> coins(random_size);
  if (randomness) {
    if (randomness_size != random_size) {
      return EncryptionResult::Error(EncryptionError::kInvalidKey,
                                     "encapsulation randomness must be " +
                                         std::to_string(random_size) +
                                         " bytes");
    }
    memcpy(coins.data(), randomness, random_size);
  } else if (!internal::RandomBytes(coins.data(), random_size)) {
    return KemFail("no random number generator");
  }

  const bool hybrid = algorithm == KeyExchangeAlgorithm::X25519_MLKEM768;
  const uint8_t* mlkem_pk =
      recipient_public_key + (hybrid ? kX25519PublicKeySize : 0);
  std::vector<uint8_t> ct(MlKemCiphertextSize(level));
  uint8_t ss_mlkem[kMLKEMSharedSecretSize];
  bool ok = internal::MlKemEncapsulate(level, mlkem_pk, coins.data(), ct.data(),
                                       ss_mlkem);
  KemEncapsulation result;
  if (ok && hybrid) {
    const uint8_t* x_pk = recipient_public_key;
    const uint8_t* eph_sk = coins.data() + kMLKEMEncapsulationRandomSize;
    uint8_t eph_pk[kX25519PublicKeySize];
    uint8_t ss_x[kX25519SharedSecretSize];
    uint8_t ss[32];
    ok = internal::X25519PublicFromPrivate(eph_sk, eph_pk) &&
         X25519SharedSecret(eph_sk, x_pk, ss_x) &&
         XWingCombiner(ss_mlkem, ss_x, eph_pk, x_pk, ss);
    if (ok) {
      result.shared_secret.assign(ss, ss + 32);
      result.ephemeral_public_key.assign(eph_pk, eph_pk + kX25519PublicKeySize);
    }
    SecureClear(ss_x, sizeof(ss_x));
    SecureClear(ss, sizeof(ss));
  } else if (ok) {
    result.shared_secret.assign(ss_mlkem, ss_mlkem + kMLKEMSharedSecretSize);
  }
  SecureClear(ss_mlkem, sizeof(ss_mlkem));
  SecureClear(coins.data(), coins.size());
  if (!ok) return KemFail("KEM encapsulation failed");
  result.kem_ciphertext = std::move(ct);
  *out = std::move(result);
  return EncryptionResult::Success();
}

EncryptionResult KemDecapsulate(
    KeyExchangeAlgorithm algorithm, const uint8_t* private_key,
    size_t private_key_size, const uint8_t* ephemeral_public_key,
    size_t ephemeral_public_key_size, const uint8_t* kem_ciphertext,
    size_t kem_ciphertext_size, uint8_t* shared_secret) {
  const int level = MlKemLevel(algorithm);
  if (!level) {
    return EncryptionResult::Error(EncryptionError::kUnsupportedType,
                                   "not a KEM key exchange");
  }
  if (!private_key || private_key_size != KemPrivateKeySize(algorithm)) {
    return EncryptionResult::Error(
        EncryptionError::kInvalidKey,
        "private key (seed) must be " +
            std::to_string(KemPrivateKeySize(algorithm)) + " bytes");
  }
  if (!shared_secret) return KemFail("no output");
  if (!kem_ciphertext || kem_ciphertext_size != MlKemCiphertextSize(level)) {
    return EncryptionResult::Error(
        EncryptionError::kInvalidBuffer,
        "KEM_CIPHERTEXT must be " + std::to_string(MlKemCiphertextSize(level)) +
            " bytes");
  }
  const bool hybrid = algorithm == KeyExchangeAlgorithm::X25519_MLKEM768;
  const size_t expected_eph = hybrid ? kX25519PublicKeySize : 0;
  if (ephemeral_public_key_size != expected_eph ||
      (expected_eph && !ephemeral_public_key)) {
    return EncryptionResult::Error(
        EncryptionError::kInvalidBuffer,
        hybrid ? "EPHEMERAL_PUBLIC_KEY must be the 32-byte X25519 key"
               : "EPHEMERAL_PUBLIC_KEY must be empty for a pure ML-KEM");
  }
  if (!hybrid) {
    return internal::MlKemDecapsulate(level, private_key, kem_ciphertext,
                                      shared_secret)
               ? EncryptionResult::Success()
               : KemFail("ML-KEM decapsulation failed");
  }
  uint8_t mlkem_seed[kMLKEMSeedSize];
  uint8_t x_sk[kX25519PrivateKeySize];
  uint8_t x_pk[kX25519PublicKeySize];
  uint8_t ss_mlkem[kMLKEMSharedSecretSize];
  uint8_t ss_x[kX25519SharedSecretSize];
  const bool ok =
      ExpandXWingSeed(private_key, mlkem_seed, x_sk) &&
      internal::X25519PublicFromPrivate(x_sk, x_pk) &&
      internal::MlKemDecapsulate(768, mlkem_seed, kem_ciphertext, ss_mlkem) &&
      X25519SharedSecret(x_sk, ephemeral_public_key, ss_x) &&
      XWingCombiner(ss_mlkem, ss_x, ephemeral_public_key, x_pk, shared_secret);
  SecureClear(mlkem_seed, sizeof(mlkem_seed));
  SecureClear(x_sk, sizeof(x_sk));
  SecureClear(ss_mlkem, sizeof(ss_mlkem));
  SecureClear(ss_x, sizeof(ss_x));
  return ok ? EncryptionResult::Success()
            : KemFail("X25519+ML-KEM-768 decapsulation failed");
}

bool DeriveKeyWithKDF(KeyDerivationFunction kdf, const uint8_t* ikm,
                      size_t ikm_size, const uint8_t* salt, size_t salt_size,
                      const uint8_t* info, size_t info_size, uint8_t* okm,
                      size_t okm_size) {
  if (!ikm || !okm || okm_size == 0 || (!salt && salt_size) ||
      (!info && info_size)) {
    return false;
  }
  switch (kdf) {
    case KeyDerivationFunction::HKDF_SHA256:
      if (okm_size > 255 * 32) return false;
      HKDF(ikm, ikm_size, salt, salt_size, info, info_size, okm, okm_size);
      return true;
    case KeyDerivationFunction::HKDF_SHA384:
      return HKDFSha384(ikm, ikm_size, salt, salt_size, info, info_size, okm,
                        okm_size);
    case KeyDerivationFunction::SHAKE256: {
      std::vector<uint8_t> input;
      input.reserve(8 + salt_size + ikm_size + info_size);
      auto be32 = [&input](size_t v) {
        for (int shift = 24; shift >= 0; shift -= 8) {
          input.push_back(static_cast<uint8_t>((v >> shift) & 0xFF));
        }
      };
      be32(salt_size);
      if (salt_size) input.insert(input.end(), salt, salt + salt_size);
      be32(ikm_size);
      input.insert(input.end(), ikm, ikm + ikm_size);
      if (info_size) input.insert(input.end(), info, info + info_size);
      const bool ok = Shake256(input.data(), input.size(), okm, okm_size);
      SecureClear(input.data(), input.size());
      return ok;
    }
  }
  return false;
}

void DeriveRecordNonce(const uint8_t* nonce_start, uint64_t record_index,
                       uint8_t* nonce) {
  if (!nonce_start || !nonce) return;
  unsigned carry = 0;
  for (int i = static_cast<int>(kAESGCMNonceSize) - 1; i >= 0; --i) {
    const unsigned sum = static_cast<unsigned>(nonce_start[i]) +
                         static_cast<unsigned>(record_index & 0xFF) + carry;
    nonce[i] = static_cast<uint8_t>(sum & 0xFF);
    carry = sum >> 8;
    record_index >>= 8;
  }
}

// =============================================================================
// EncryptionContext Implementation
// =============================================================================

EncryptionContext::EncryptionContext(const uint8_t* key, size_t key_size)
    : valid_(false) {
  if (key && key_size == kEncryptionKeySize) {
    memcpy(key_, key, kEncryptionKeySize);
    valid_ = true;
  } else {
    memset(key_, 0, kEncryptionKeySize);
  }
}

EncryptionContext::EncryptionContext(const std::vector<uint8_t>& key)
    : EncryptionContext(key.data(), key.size()) {}

EncryptionContext EncryptionContext::FromHex(const std::string& hex_key) {
  std::vector<uint8_t> key;
  key.reserve(hex_key.length() / 2);
  for (size_t i = 0; i + 1 < hex_key.length(); i += 2) {
    char byte_str[3] = {hex_key[i], hex_key[i + 1], 0};
    key.push_back(static_cast<uint8_t>(strtol(byte_str, nullptr, 16)));
  }
  return EncryptionContext(key);
}

EncryptionContext::~EncryptionContext() {
  volatile uint8_t* p = key_;
  for (size_t i = 0; i < kEncryptionKeySize; i++) p[i] = 0;
}

EncryptionContext::EncryptionContext(EncryptionContext&& other) noexcept
    : valid_(other.valid_) {
  std::memcpy(key_, other.key_, kEncryptionKeySize);
  // Clear the source using volatile write to prevent optimization (Task 29)
  SecureClear(other.key_, kEncryptionKeySize);
  other.valid_ = false;
}

EncryptionContext& EncryptionContext::operator=(EncryptionContext&& other) noexcept {
  if (this != &other) {
    // Clear our current key
    volatile uint8_t* p = key_;
    for (size_t i = 0; i < kEncryptionKeySize; i++) p[i] = 0;
    // Move from other
    std::memcpy(key_, other.key_, kEncryptionKeySize);
    valid_ = other.valid_;
    // Clear the source using volatile write to prevent optimization (Task 29)
    SecureClear(other.key_, kEncryptionKeySize);
    other.valid_ = false;
  }
  return *this;
}

void EncryptionContext::DeriveFieldKey(uint16_t field_id, uint8_t* out_key,
                                       uint32_t record_index) const {
  // Binary info: "flatbuffers-field" + BE(field_id) + BE(record_index)
  uint8_t info[32] = "flatbuffers-field";
  info[17] = static_cast<uint8_t>(field_id >> 8);
  info[18] = static_cast<uint8_t>(field_id & 0xFF);
  info[19] = static_cast<uint8_t>((record_index >> 24) & 0xFF);
  info[20] = static_cast<uint8_t>((record_index >> 16) & 0xFF);
  info[21] = static_cast<uint8_t>((record_index >> 8) & 0xFF);
  info[22] = static_cast<uint8_t>(record_index & 0xFF);
  internal::DeriveKey(key_, kEncryptionKeySize, info, 23, out_key, kEncryptionKeySize);
}

void EncryptionContext::DeriveFieldIV(uint16_t field_id, uint8_t* out_iv,
                                      uint32_t record_index) const {
  // Binary info: "flatbuffers-iv" + BE(field_id) + BE(record_index)
  uint8_t info[32] = "flatbuffers-iv";
  info[14] = static_cast<uint8_t>(field_id >> 8);
  info[15] = static_cast<uint8_t>(field_id & 0xFF);
  info[16] = static_cast<uint8_t>((record_index >> 24) & 0xFF);
  info[17] = static_cast<uint8_t>((record_index >> 16) & 0xFF);
  info[18] = static_cast<uint8_t>((record_index >> 8) & 0xFF);
  info[19] = static_cast<uint8_t>(record_index & 0xFF);
  internal::DeriveKey(key_, kEncryptionKeySize, info, 20, out_iv, kEncryptionIVSize);
}

void EncryptionContext::DeriveBufferKey(uint32_t record_index,
                                        uint8_t* out_key) const {
  // Binary info: "flatbuffers-buffer-v3" + BE(record_index)
  static const char kLabel[] = "flatbuffers-buffer-v3";
  const size_t label_size = sizeof(kLabel) - 1;
  uint8_t info[sizeof(kLabel) - 1 + 4];
  memcpy(info, kLabel, label_size);
  info[label_size + 0] = static_cast<uint8_t>((record_index >> 24) & 0xFF);
  info[label_size + 1] = static_cast<uint8_t>((record_index >> 16) & 0xFF);
  info[label_size + 2] = static_cast<uint8_t>((record_index >> 8) & 0xFF);
  info[label_size + 3] = static_cast<uint8_t>(record_index & 0xFF);
  internal::DeriveKey(key_, kEncryptionKeySize, info, sizeof(info), out_key,
                      kEncryptionKeySize);
}

void FieldInstanceIV(uint32_t position, uint8_t* out_iv) {
  memset(out_iv, 0, kEncryptionIVSize);
  out_iv[0] = static_cast<uint8_t>((position >> 24) & 0xFF);
  out_iv[1] = static_cast<uint8_t>((position >> 16) & 0xFF);
  out_iv[2] = static_cast<uint8_t>((position >> 8) & 0xFF);
  out_iv[3] = static_cast<uint8_t>(position & 0xFF);
}

// =============================================================================
// Field encryption functions
// =============================================================================

void EncryptScalar(uint8_t* value, size_t size,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index) {
  uint8_t field_key[kEncryptionKeySize];
  uint8_t field_iv[kEncryptionIVSize];
  ctx.DeriveFieldKey(field_id, field_key, record_index);
  ctx.DeriveFieldIV(field_id, field_iv, record_index);
  EncryptBytes(value, size, field_key, field_iv);
  SecureClear(field_key, kEncryptionKeySize);
  SecureClear(field_iv, kEncryptionIVSize);
}

void EncryptString(uint8_t* str, size_t length,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index) {
  uint8_t field_key[kEncryptionKeySize];
  uint8_t field_iv[kEncryptionIVSize];
  ctx.DeriveFieldKey(field_id, field_key, record_index);
  ctx.DeriveFieldIV(field_id, field_iv, record_index);
  EncryptBytes(str, length, field_key, field_iv);
  SecureClear(field_key, kEncryptionKeySize);
  SecureClear(field_iv, kEncryptionIVSize);
}

void EncryptVector(uint8_t* data, size_t element_size, size_t count,
                   const EncryptionContext& ctx, uint16_t field_id,
                   uint32_t record_index) {
  uint8_t field_key[kEncryptionKeySize];
  uint8_t field_iv[kEncryptionIVSize];
  ctx.DeriveFieldKey(field_id, field_key, record_index);
  ctx.DeriveFieldIV(field_id, field_iv, record_index);
  EncryptBytes(data, element_size * count, field_key, field_iv);
  SecureClear(field_key, kEncryptionKeySize);
  SecureClear(field_iv, kEncryptionIVSize);
}

// =============================================================================
// Buffer MAC (Task 23)
// =============================================================================

void ComputeBufferMAC(const uint8_t* buffer, size_t buffer_size,
                      const EncryptionContext& ctx, uint8_t* out_mac) {
  // Derive MAC key from context key
  uint8_t mac_key[kEncryptionKeySize];
  const char* info = "flatbuffers-mac-key";
  internal::DeriveKey(ctx.GetKey(), kEncryptionKeySize,
                      reinterpret_cast<const uint8_t*>(info), strlen(info),
                      mac_key, kEncryptionKeySize);
  HMACSha256(mac_key, kEncryptionKeySize, buffer, buffer_size, out_mac);
  SecureClear(mac_key, kEncryptionKeySize);
}

bool VerifyBufferMAC(const uint8_t* buffer, size_t buffer_size,
                     const EncryptionContext& ctx, const uint8_t* mac) {
  uint8_t mac_key[kEncryptionKeySize];
  const char* info = "flatbuffers-mac-key";
  internal::DeriveKey(ctx.GetKey(), kEncryptionKeySize,
                      reinterpret_cast<const uint8_t*>(info), strlen(info),
                      mac_key, kEncryptionKeySize);
  bool result = HMACSha256Verify(mac_key, kEncryptionKeySize,
                                  buffer, buffer_size, mac);
  SecureClear(mac_key, kEncryptionKeySize);
  return result;
}

// =============================================================================
// Schema helpers
// =============================================================================

bool IsFieldEncrypted(const reflection::Field* field) {
  if (!field) return false;
  auto attrs = field->attributes();
  if (!attrs) return false;
  for (auto kv : *attrs) {
    if (kv && kv->key() && kv->key()->str() == "encrypted") {
      return true;
    }
  }
  return false;
}

std::vector<uint16_t> GetEncryptedFieldIds(
    const uint8_t* schema, size_t schema_size, const char* root_type_name) {
  std::vector<uint16_t> result;
  if (!schema || schema_size == 0) return result;

  auto schema_root = reflection::GetSchema(schema);
  if (!schema_root) return result;

  auto objects = schema_root->objects();
  if (!objects) return result;

  const reflection::Object* root_object = nullptr;
  if (root_type_name) {
    for (auto obj : *objects) {
      if (obj && obj->name() && obj->name()->str() == root_type_name) {
        root_object = obj;
        break;
      }
    }
  } else if (schema_root->root_table()) {
    root_object = schema_root->root_table();
  }

  if (!root_object || !root_object->fields()) return result;

  for (auto field : *root_object->fields()) {
    if (IsFieldEncrypted(field)) {
      result.push_back(field->id());
    }
  }
  return result;
}

// =============================================================================
// Buffer encryption
// =============================================================================

namespace internal {

EncryptionResult ProcessTable(
    uint8_t* buffer, size_t buffer_size,
    const reflection::Object* object,
    const reflection::Schema* schema,
    uoffset_t table_offset,
    const EncryptionContext& ctx, bool encrypt) {
  if (!object || !schema || !buffer) {
    return EncryptionResult::Error(EncryptionError::kInvalidBuffer, "Invalid parameters");
  }

  auto vtable_offset_loc = table_offset;
  if (vtable_offset_loc + sizeof(soffset_t) > buffer_size) {
    return EncryptionResult::Error(EncryptionError::kInvalidBuffer, "Table offset out of bounds");
  }

  soffset_t vtable_offset_delta = ReadScalar<soffset_t>(buffer + vtable_offset_loc);
  auto vtable_loc = table_offset - vtable_offset_delta;

  if (vtable_loc + sizeof(voffset_t) * 2 > buffer_size) {
    return EncryptionResult::Error(EncryptionError::kInvalidBuffer, "VTable out of bounds");
  }

  auto vtable = buffer + vtable_loc;
  auto vtable_size = ReadScalar<voffset_t>(vtable);

  auto fields = object->fields();
  if (!fields) return EncryptionResult::Success();

  for (auto field : *fields) {
    if (!field) continue;

    bool is_encrypted = IsFieldEncrypted(field);
    if (!is_encrypted) {
      auto field_type = field->type();
      if (field_type && field_type->base_type() == reflection::BaseType::Obj) {
        auto field_id = field->id();
        if ((field_id + 2) * sizeof(voffset_t) >= vtable_size) continue;
        auto field_offset = ReadScalar<voffset_t>(vtable + (field_id + 2) * sizeof(voffset_t));
        if (field_offset == 0) continue;
        auto field_loc = table_offset + field_offset;
        if (field_loc + sizeof(uoffset_t) > buffer_size) continue;
        auto nested_offset = ReadScalar<uoffset_t>(buffer + field_loc);
        auto nested_table_loc = field_loc + nested_offset;
        auto nested_object_idx = field_type->index();
        if (nested_object_idx >= 0 &&
            static_cast<size_t>(nested_object_idx) < schema->objects()->size()) {
          auto nested_object = schema->objects()->Get(nested_object_idx);
          auto result = ProcessTable(buffer, buffer_size, nested_object, schema,
                                     nested_table_loc, ctx, encrypt);
          if (!result.ok()) return result;
        }
      }
      continue;
    }

    auto field_id = field->id();
    if ((field_id + 2) * sizeof(voffset_t) >= vtable_size) continue;
    auto field_offset = ReadScalar<voffset_t>(vtable + (field_id + 2) * sizeof(voffset_t));
    if (field_offset == 0) continue;

    auto field_loc = table_offset + field_offset;
    auto field_type = field->type();
    if (!field_type) continue;

    auto base_type = field_type->base_type();

    switch (base_type) {
      case reflection::BaseType::Bool:
      case reflection::BaseType::Byte:
      case reflection::BaseType::UByte:
        if (field_loc + 1 <= buffer_size) EncryptScalar(buffer + field_loc, 1, ctx, field_id);
        break;
      case reflection::BaseType::Short:
      case reflection::BaseType::UShort:
        if (field_loc + 2 <= buffer_size) EncryptScalar(buffer + field_loc, 2, ctx, field_id);
        break;
      case reflection::BaseType::Int:
      case reflection::BaseType::UInt:
      case reflection::BaseType::Float:
        if (field_loc + 4 <= buffer_size) EncryptScalar(buffer + field_loc, 4, ctx, field_id);
        break;
      case reflection::BaseType::Long:
      case reflection::BaseType::ULong:
      case reflection::BaseType::Double:
        if (field_loc + 8 <= buffer_size) EncryptScalar(buffer + field_loc, 8, ctx, field_id);
        break;
      case reflection::BaseType::String: {
        if (field_loc + sizeof(uoffset_t) > buffer_size) break;
        auto string_offset = ReadScalar<uoffset_t>(buffer + field_loc);
        auto string_loc = field_loc + string_offset;
        if (string_loc + sizeof(uoffset_t) > buffer_size) break;
        auto string_len = ReadScalar<uoffset_t>(buffer + string_loc);
        auto string_data = string_loc + sizeof(uoffset_t);
        if (string_data + string_len <= buffer_size) {
          EncryptString(buffer + string_data, string_len, ctx, field_id);
        }
        break;
      }
      case reflection::BaseType::Vector: {
        if (field_loc + sizeof(uoffset_t) > buffer_size) break;
        auto vec_offset = ReadScalar<uoffset_t>(buffer + field_loc);
        auto vec_loc = field_loc + vec_offset;
        if (vec_loc + sizeof(uoffset_t) > buffer_size) break;
        auto vec_len = ReadScalar<uoffset_t>(buffer + vec_loc);
        auto vec_data = vec_loc + sizeof(uoffset_t);
        auto elem_type = field_type->element();
        size_t elem_size = 0;
        switch (elem_type) {
          case reflection::BaseType::Byte:
          case reflection::BaseType::UByte:
          case reflection::BaseType::Bool: elem_size = 1; break;
          case reflection::BaseType::Short:
          case reflection::BaseType::UShort: elem_size = 2; break;
          case reflection::BaseType::Int:
          case reflection::BaseType::UInt:
          case reflection::BaseType::Float: elem_size = 4; break;
          case reflection::BaseType::Long:
          case reflection::BaseType::ULong:
          case reflection::BaseType::Double: elem_size = 8; break;
          default: break;
        }
        if (elem_size > 0 && vec_data + vec_len * elem_size <= buffer_size) {
          EncryptVector(buffer + vec_data, elem_size, vec_len, ctx, field_id);
        }
        break;
      }
      case reflection::BaseType::Obj: {
        auto obj_idx = field_type->index();
        if (obj_idx < 0 || static_cast<size_t>(obj_idx) >= schema->objects()->size()) break;
        auto struct_def = schema->objects()->Get(obj_idx);
        if (!struct_def || !struct_def->is_struct()) break;
        auto struct_size = struct_def->bytesize();
        if (field_loc + struct_size <= buffer_size) {
          uint8_t field_key[kEncryptionKeySize];
          uint8_t field_iv[kEncryptionIVSize];
          ctx.DeriveFieldKey(field_id, field_key);
          ctx.DeriveFieldIV(field_id, field_iv);
          EncryptBytes(buffer + field_loc, struct_size, field_key, field_iv);
        }
        break;
      }
      default: break;
    }
  }
  return EncryptionResult::Success();
}

}  // namespace internal

// =============================================================================
// Format 3: a key stream per encrypted instance
// =============================================================================
//
// K = DeriveBufferKey(record_index); each encrypted instance (a scalar, a
// struct, a string's bytes, a vector's elements, each string of a vector of
// strings) is AES-256-CTR encrypted with K and FieldInstanceIV(position of its
// first byte). The walk reaches every table: table-typed fields, vectors of
// tables and union members. A table reached twice (shared by offset) and bytes
// reached twice (a shared string) are processed once, so decrypting walks the
// same instances with the same IVs.

namespace {

const int kMaxEncryptionDepth = 64;

EncryptionResult Fail(EncryptionError error, const std::string& message) {
  return EncryptionResult::Error(error, message);
}

std::string FieldName(const reflection::Object* object,
                      const reflection::Field* field) {
  std::string name = object && object->name() ? object->name()->str() : "?";
  name += ".";
  name += field && field->name() ? field->name()->str() : "?";
  return name;
}

EncryptionResult Refuse(const reflection::Object* object,
                        const reflection::Field* field, const char* reason) {
  return Fail(EncryptionError::kUnsupportedType,
              "field " + FieldName(object, field) + ": " + reason);
}

EncryptionResult Malformed(const reflection::Object* object,
                           const reflection::Field* field) {
  return Fail(EncryptionError::kInvalidBuffer,
              "field " + FieldName(object, field) +
                  " points outside the buffer or is malformed");
}

size_t ScalarSize(reflection::BaseType type) {
  switch (type) {
    case reflection::BaseType::Bool:
    case reflection::BaseType::Byte:
    case reflection::BaseType::UByte: return 1;
    case reflection::BaseType::Short:
    case reflection::BaseType::UShort: return 2;
    case reflection::BaseType::Int:
    case reflection::BaseType::UInt:
    case reflection::BaseType::Float: return 4;
    case reflection::BaseType::Long:
    case reflection::BaseType::ULong:
    case reflection::BaseType::Double: return 8;
    default: return 0;
  }
}

const reflection::Object* ObjectAt(const reflection::Schema* schema,
                                   int32_t index) {
  auto objects = schema->objects();
  if (!objects || index < 0 || static_cast<uoffset_t>(index) >= objects->size())
    return nullptr;
  return objects->Get(static_cast<uoffset_t>(index));
}

const reflection::Enum* EnumAt(const reflection::Schema* schema,
                               int32_t index) {
  auto enums = schema->enums();
  if (!enums || index < 0 || static_cast<uoffset_t>(index) >= enums->size())
    return nullptr;
  return enums->Get(static_cast<uoffset_t>(index));
}

// True when a struct (or a struct nested in it) marks its own fields
// (encrypted). Format 3 encrypts a struct only as a whole.
bool StructHasEncryptedField(const reflection::Schema* schema,
                             const reflection::Object* object, int depth) {
  if (!object || !object->fields() || depth > kMaxEncryptionDepth) return false;
  for (auto field : *object->fields()) {
    if (!field) continue;
    if (IsFieldEncrypted(field)) return true;
    auto type = field->type();
    if (!type) continue;
    if (type->base_type() == reflection::BaseType::Obj ||
        (type->base_type() == reflection::BaseType::Array &&
         type->element() == reflection::BaseType::Obj)) {
      auto nested = ObjectAt(schema, type->index());
      if (nested && nested->is_struct() &&
          StructHasEncryptedField(schema, nested, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

// Refuses an (encrypted) field whose type format 3 cannot encrypt in place.
EncryptionResult CheckEncryptable(const reflection::Schema* schema,
                                  const reflection::Object* object,
                                  const reflection::Field* field) {
  auto type = field->type();
  const auto base = type->base_type();
  if (field->offset64()) {
    return Refuse(object, field,
                  "(encrypted) on a field with 64-bit offsets is not "
                  "supported");
  }
  if (ScalarSize(base) > 0 || base == reflection::BaseType::String) {
    return EncryptionResult::Success();
  }
  switch (base) {
    case reflection::BaseType::Obj: {
      auto nested = ObjectAt(schema, type->index());
      if (nested && nested->is_struct()) return EncryptionResult::Success();
      return Refuse(object, field,
                    "(encrypted) on a table is not supported: its offsets "
                    "must stay readable; mark the fields inside the table "
                    "(encrypted)");
    }
    case reflection::BaseType::Vector: {
      const auto element = type->element();
      if (ScalarSize(element) > 0 || element == reflection::BaseType::String) {
        return EncryptionResult::Success();
      }
      if (element == reflection::BaseType::Obj) {
        auto nested = ObjectAt(schema, type->index());
        if (nested && nested->is_struct()) return EncryptionResult::Success();
        return Refuse(object, field,
                      "(encrypted) on a vector of tables is not supported: "
                      "its offsets must stay readable; mark the fields inside "
                      "the table (encrypted)");
      }
      return Refuse(object, field,
                    "(encrypted) on a vector of unions is not supported; mark "
                    "the fields inside the member tables (encrypted)");
    }
    case reflection::BaseType::UType:
      return Refuse(object, field,
                    "(encrypted) on a union type field is not supported: the "
                    "type selects how the value is read");
    case reflection::BaseType::Union:
      return Refuse(object, field,
                    "(encrypted) on a union is not supported; mark the fields "
                    "inside the member tables (encrypted)");
    default:
      return Refuse(object, field,
                    "(encrypted) is not supported on this field type");
  }
}

// Checks every table reachable from `object` before any byte changes, so an
// unsupported (encrypted) field is refused instead of left in plaintext.
EncryptionResult ValidateObject(const reflection::Schema* schema,
                                const reflection::Object* object,
                                std::set<const reflection::Object*>* seen) {
  if (!seen->insert(object).second) return EncryptionResult::Success();
  auto fields = object->fields();
  if (!fields) return EncryptionResult::Success();
  for (auto field : *fields) {
    if (!field || !field->type()) continue;
    auto type = field->type();
    const auto base = type->base_type();
    if (IsFieldEncrypted(field)) {
      auto result = CheckEncryptable(schema, object, field);
      if (!result.ok()) return result;
      continue;
    }
    if (base == reflection::BaseType::Obj ||
        (base == reflection::BaseType::Vector &&
         type->element() == reflection::BaseType::Obj)) {
      auto nested = ObjectAt(schema, type->index());
      if (!nested) continue;
      if (nested->is_struct()) {
        if (StructHasEncryptedField(schema, nested, 0)) {
          return Refuse(object, field,
                        "its struct marks fields (encrypted) one by one, "
                        "which is not supported; mark the struct-typed "
                        "field (encrypted) to encrypt the whole struct");
        }
        continue;
      }
      auto result = ValidateObject(schema, nested, seen);
      if (!result.ok()) return result;
      continue;
    }
    if (base == reflection::BaseType::Union ||
        (base == reflection::BaseType::Vector &&
         type->element() == reflection::BaseType::Union)) {
      auto union_def = EnumAt(schema, type->index());
      if (!union_def || !union_def->values()) continue;
      for (auto value : *union_def->values()) {
        auto member_type = value ? value->union_type() : nullptr;
        if (!member_type ||
            member_type->base_type() != reflection::BaseType::Obj) {
          continue;
        }
        auto member = ObjectAt(schema, member_type->index());
        if (!member) continue;
        if (member->is_struct()) {
          if (StructHasEncryptedField(schema, member, 0)) {
            return Refuse(object, field,
                          "a union member struct marks fields (encrypted), "
                          "which is not supported");
          }
          continue;
        }
        auto result = ValidateObject(schema, member, seen);
        if (!result.ok()) return result;
      }
    }
  }
  return EncryptionResult::Success();
}

struct CipherV3 {
  uint8_t* buf;
  size_t size;
  const reflection::Schema* schema;
  uint8_t key[kEncryptionKeySize];
  bool apply;  // false: a dry run that only checks the buffer
  std::set<uint64_t> tables;
  std::set<uint64_t> regions;
  // When set, every encrypted instance's [start, start + length).
  std::map<uint64_t, uint64_t>* spans = nullptr;
  // Treat every field that holds a value as (encrypted).
  bool all_fields = false;
  // Where readable strings and vectors start (collected with spans).
  std::set<uint64_t> readable;
};

bool InBounds(const CipherV3& c, uint64_t pos, uint64_t len) {
  return pos <= c.size && len <= c.size - pos;
}

const uint8_t* At(const CipherV3& c, uint64_t pos) {
  return c.buf + static_cast<size_t>(pos);
}

// Follows the uoffset_t at `pos` to the object it refers to.
bool Follow(const CipherV3& c, uint64_t pos, uint64_t* out) {
  if (!InBounds(c, pos, sizeof(uoffset_t))) return false;
  const uint64_t target = pos + ReadScalar<uoffset_t>(At(c, pos));
  if (!InBounds(c, target, sizeof(uoffset_t))) return false;
  *out = target;
  return true;
}

// Sets *loc to the position of the field's inline value in the table at
// `table`, or to 0 when the field is absent. False when the table is
// malformed.
bool FieldLoc(const CipherV3& c, uint64_t table,
              const reflection::Field* field, uint64_t* loc) {
  *loc = 0;
  if (!InBounds(c, table, sizeof(soffset_t))) return false;
  const int64_t vtable_pos = static_cast<int64_t>(table) -
                             static_cast<int64_t>(ReadScalar<soffset_t>(At(c, table)));
  if (vtable_pos < 0) return false;
  const uint64_t vtable = static_cast<uint64_t>(vtable_pos);
  if (!InBounds(c, vtable, 2 * sizeof(voffset_t))) return false;
  const voffset_t vtable_size = ReadScalar<voffset_t>(At(c, vtable));
  const voffset_t table_size =
      ReadScalar<voffset_t>(At(c, vtable + sizeof(voffset_t)));
  if (static_cast<size_t>(vtable_size) < 2 * sizeof(voffset_t) ||
      (vtable_size & 1) != 0 ||
      !InBounds(c, vtable, vtable_size) || !InBounds(c, table, table_size)) {
    return false;
  }
  const uint64_t slot = field->offset();
  if (slot + sizeof(voffset_t) > static_cast<uint64_t>(vtable_size)) {
    return true;  // absent
  }
  const voffset_t field_offset = ReadScalar<voffset_t>(At(c, vtable + slot));
  if (field_offset == 0) return true;  // absent
  if (field_offset >= table_size) return false;
  *loc = table + field_offset;
  return true;
}

// The [start, start + len) bytes of the string referred to at `ref`.
bool StringBytes(const CipherV3& c, uint64_t ref, uint64_t* start,
                 uint64_t* len) {
  uint64_t str;
  if (!Follow(c, ref, &str)) return false;
  const uint64_t length = ReadScalar<uoffset_t>(At(c, str));
  // The length, the bytes, and the NUL terminator (never encrypted).
  if (!InBounds(c, str + sizeof(uoffset_t), length + 1)) return false;
  *start = str + sizeof(uoffset_t);
  *len = length;
  return true;
}

// The element data and count of the vector referred to at `ref`.
bool VectorElements(const CipherV3& c, uint64_t ref, uint64_t element_size,
                    uint64_t* data, uint64_t* count) {
  uint64_t vec;
  if (!Follow(c, ref, &vec)) return false;
  const uint64_t n = ReadScalar<uoffset_t>(At(c, vec));
  if (!InBounds(c, vec + sizeof(uoffset_t), n * element_size)) return false;
  *data = vec + sizeof(uoffset_t);
  *count = n;
  return true;
}

// Encrypts (or decrypts) one instance in place, once.
void CryptInstance(CipherV3& c, uint64_t start, uint64_t len) {
  if (len == 0 || !c.regions.insert(start).second) return;
  if (c.spans) (*c.spans)[start] = len;
  if (!c.apply) return;
  uint8_t iv[kEncryptionIVSize];
  FieldInstanceIV(static_cast<uint32_t>(start), iv);
  EncryptBytes(c.buf + static_cast<size_t>(start), static_cast<size_t>(len),
               c.key, iv);
}

EncryptionResult CryptField(CipherV3& c, const reflection::Object* object,
                            const reflection::Field* field, uint64_t loc) {
  auto type = field->type();
  const auto base = type->base_type();
  const uint64_t scalar = ScalarSize(base);
  if (scalar > 0) {
    if (!InBounds(c, loc, scalar)) return Malformed(object, field);
    CryptInstance(c, loc, scalar);
    return EncryptionResult::Success();
  }
  switch (base) {
    case reflection::BaseType::String: {
      uint64_t start = 0, len = 0;
      if (!StringBytes(c, loc, &start, &len)) return Malformed(object, field);
      CryptInstance(c, start, len);
      return EncryptionResult::Success();
    }
    case reflection::BaseType::Obj: {
      auto nested = ObjectAt(c.schema, type->index());
      if (!nested || !nested->is_struct()) {
        return CheckEncryptable(c.schema, object, field);
      }
      const uint64_t size = static_cast<uint64_t>(nested->bytesize());
      if (!InBounds(c, loc, size)) return Malformed(object, field);
      CryptInstance(c, loc, size);
      return EncryptionResult::Success();
    }
    case reflection::BaseType::Vector: {
      const auto element = type->element();
      uint64_t element_size = ScalarSize(element);
      if (element == reflection::BaseType::Obj) {
        auto nested = ObjectAt(c.schema, type->index());
        if (!nested || !nested->is_struct()) {
          return CheckEncryptable(c.schema, object, field);
        }
        element_size = static_cast<uint64_t>(nested->bytesize());
      }
      if (element == reflection::BaseType::String) {
        uint64_t data = 0, count = 0;
        if (!VectorElements(c, loc, sizeof(uoffset_t), &data, &count)) {
          return Malformed(object, field);
        }
        for (uint64_t i = 0; i < count; i++) {
          uint64_t start = 0, len = 0;
          if (!StringBytes(c, data + i * sizeof(uoffset_t), &start, &len)) {
            return Malformed(object, field);
          }
          CryptInstance(c, start, len);
        }
        return EncryptionResult::Success();
      }
      if (element_size == 0) return CheckEncryptable(c.schema, object, field);
      uint64_t data = 0, count = 0;
      if (!VectorElements(c, loc, element_size, &data, &count)) {
        return Malformed(object, field);
      }
      CryptInstance(c, data, count * element_size);
      return EncryptionResult::Success();
    }
    default: return CheckEncryptable(c.schema, object, field);
  }
}

const reflection::Field* UnionTypeField(const reflection::Object* object,
                                        const reflection::Field* field) {
  if (field->id() == 0 || !object->fields()) return nullptr;
  for (auto candidate : *object->fields()) {
    if (candidate && candidate->id() + 1 == field->id()) return candidate;
  }
  return nullptr;
}

// Holds a value itself: neither a table, a vector of tables, a union nor a
// union's type.
bool IsLeaf(const CipherV3& c, const reflection::Field* field) {
  auto type = field->type();
  auto base = type->base_type();
  if (base == reflection::BaseType::Vector) base = type->element();
  if (base == reflection::BaseType::Obj) {
    auto nested = ObjectAt(c.schema, type->index());
    return nested && nested->is_struct();
  }
  return base != reflection::BaseType::UType &&
         base != reflection::BaseType::Union;
}

// Remembers where a field that stays readable keeps its string or vector.
bool NoteReadable(CipherV3& c, const reflection::Field* field, uint64_t loc) {
  auto type = field->type();
  uint64_t start = 0, len = 0;
  if (type->base_type() == reflection::BaseType::String) {
    if (!StringBytes(c, loc, &start, &len)) return false;
    c.readable.insert(start);
  } else if (type->base_type() == reflection::BaseType::Vector) {
    if (type->element() == reflection::BaseType::String) {
      uint64_t data = 0, count = 0;
      if (!VectorElements(c, loc, sizeof(uoffset_t), &data, &count)) return false;
      for (uint64_t i = 0; i < count; i++) {
        if (!StringBytes(c, data + i * sizeof(uoffset_t), &start, &len)) {
          return false;
        }
        c.readable.insert(start);
      }
    } else {
      if (!Follow(c, loc, &start)) return false;
      c.readable.insert(start + sizeof(uoffset_t));
    }
  }
  return true;
}

EncryptionResult WalkTable(CipherV3& c, const reflection::Object* object,
                           uint64_t table, int depth);

// Walks the union member whose type is `member_type` and whose offset is at
// `ref`.
EncryptionResult WalkUnionMember(CipherV3& c, const reflection::Object* object,
                                 const reflection::Field* field,
                                 uint8_t member_type, uint64_t ref,
                                 int depth) {
  if (member_type == 0) return EncryptionResult::Success();  // NONE
  auto union_def = EnumAt(c.schema, field->type()->index());
  if (!union_def || !union_def->values()) return Malformed(object, field);
  const reflection::EnumVal* value = nullptr;
  for (auto candidate : *union_def->values()) {
    if (candidate && candidate->value() == member_type) {
      value = candidate;
      break;
    }
  }
  // A member type this schema does not know has no (encrypted) fields here.
  if (!value || !value->union_type() ||
      value->union_type()->base_type() != reflection::BaseType::Obj) {
    return EncryptionResult::Success();
  }
  auto member = ObjectAt(c.schema, value->union_type()->index());
  if (!member || member->is_struct()) return EncryptionResult::Success();
  uint64_t member_table = 0;
  if (!Follow(c, ref, &member_table)) return Malformed(object, field);
  return WalkTable(c, member, member_table, depth + 1);
}

EncryptionResult WalkTable(CipherV3& c, const reflection::Object* object,
                           uint64_t table, int depth) {
  if (depth > kMaxEncryptionDepth) {
    return Fail(EncryptionError::kInvalidBuffer,
                "tables nested deeper than 64 levels");
  }
  if (!c.tables.insert(table).second) return EncryptionResult::Success();
  auto fields = object->fields();
  if (!fields) return EncryptionResult::Success();
  for (auto field : *fields) {
    if (!field || !field->type()) continue;
    uint64_t loc = 0;
    if (!FieldLoc(c, table, field, &loc)) return Malformed(object, field);
    if (loc == 0) continue;
    if (IsFieldEncrypted(field) || (c.all_fields && IsLeaf(c, field))) {
      auto result = CryptField(c, object, field, loc);
      if (!result.ok()) return result;
      continue;
    }
    if (c.spans && !NoteReadable(c, field, loc)) return Malformed(object, field);
    auto type = field->type();
    switch (type->base_type()) {
      case reflection::BaseType::Obj: {
        auto nested = ObjectAt(c.schema, type->index());
        if (!nested || nested->is_struct()) break;
        uint64_t nested_table = 0;
        if (!Follow(c, loc, &nested_table)) return Malformed(object, field);
        auto result = WalkTable(c, nested, nested_table, depth + 1);
        if (!result.ok()) return result;
        break;
      }
      case reflection::BaseType::Vector: {
        if (type->element() == reflection::BaseType::Obj) {
          auto nested = ObjectAt(c.schema, type->index());
          if (!nested || nested->is_struct()) break;
          uint64_t data = 0, count = 0;
          if (!VectorElements(c, loc, sizeof(uoffset_t), &data, &count)) {
            return Malformed(object, field);
          }
          for (uint64_t i = 0; i < count; i++) {
            uint64_t element = 0;
            if (!Follow(c, data + i * sizeof(uoffset_t), &element)) {
              return Malformed(object, field);
            }
            auto result = WalkTable(c, nested, element, depth + 1);
            if (!result.ok()) return result;
          }
        } else if (type->element() == reflection::BaseType::Union) {
          auto type_field = UnionTypeField(object, field);
          if (!type_field) return Malformed(object, field);
          uint64_t types_loc = 0;
          if (!FieldLoc(c, table, type_field, &types_loc)) {
            return Malformed(object, field);
          }
          if (types_loc == 0) break;
          uint64_t types = 0, type_count = 0, data = 0, count = 0;
          if (!VectorElements(c, types_loc, 1, &types, &type_count) ||
              !VectorElements(c, loc, sizeof(uoffset_t), &data, &count) ||
              type_count != count) {
            return Malformed(object, field);
          }
          for (uint64_t i = 0; i < count; i++) {
            auto result =
                WalkUnionMember(c, object, field, *At(c, types + i),
                                data + i * sizeof(uoffset_t), depth);
            if (!result.ok()) return result;
          }
        }
        break;
      }
      case reflection::BaseType::Union: {
        auto type_field = UnionTypeField(object, field);
        if (!type_field) return Malformed(object, field);
        uint64_t type_loc = 0;
        if (!FieldLoc(c, table, type_field, &type_loc) ||
            (type_loc != 0 && !InBounds(c, type_loc, 1))) {
          return Malformed(object, field);
        }
        if (type_loc == 0) break;
        auto result =
            WalkUnionMember(c, object, field, *At(c, type_loc), loc, depth);
        if (!result.ok()) return result;
        break;
      }
      default: break;
    }
  }
  return EncryptionResult::Success();
}

EncryptionResult CipherBufferV3(uint8_t* buffer, size_t buffer_size,
                                const reflection::Schema* schema,
                                const EncryptionContext& ctx,
                                uint32_t record_index) {
  auto root_object = schema->root_table();
  std::set<const reflection::Object*> seen;
  auto result = ValidateObject(schema, root_object, &seen);
  if (!result.ok()) return result;

  CipherV3 c;
  c.buf = buffer;
  c.size = buffer_size;
  c.schema = schema;
  const uint64_t root = ReadScalar<uoffset_t>(buffer);
  if (!InBounds(c, root, sizeof(soffset_t))) {
    return Fail(EncryptionError::kInvalidBuffer, "Root offset out of bounds");
  }

  // A dry run first: a malformed buffer fails before any byte changes.
  c.apply = false;
  result = WalkTable(c, root_object, root, 0);
  if (!result.ok()) return result;

  c.apply = true;
  c.tables.clear();
  c.regions.clear();
  ctx.DeriveBufferKey(record_index, c.key);
  result = WalkTable(c, root_object, root, 0);
  SecureClear(c.key, kEncryptionKeySize);
  return result;
}

EncryptionResult CipherBuffer(uint8_t* buffer, size_t buffer_size,
                              const uint8_t* schema, size_t schema_size,
                              const EncryptionContext& ctx,
                              uint32_t record_index, uint8_t version,
                              bool encrypt) {
  if (!ctx.IsValid()) {
    return Fail(EncryptionError::kInvalidKey, "Invalid encryption key");
  }
  if (!buffer || buffer_size < sizeof(uoffset_t) ||
      buffer_size > static_cast<size_t>(FLATBUFFERS_MAX_BUFFER_SIZE)) {
    return Fail(EncryptionError::kInvalidBuffer, "Invalid buffer");
  }
  if (!schema || schema_size == 0) {
    return Fail(EncryptionError::kInvalidSchema, "Invalid schema");
  }
  Verifier verifier(schema, schema_size);
  if (!reflection::VerifySchemaBuffer(verifier)) {
    return Fail(EncryptionError::kInvalidSchema,
                "Schema is not a valid binary schema (.bfbs)");
  }
  auto schema_root = reflection::GetSchema(schema);
  auto root_table = schema_root->root_table();
  if (!root_table) {
    return Fail(EncryptionError::kInvalidSchema, "No root table in schema");
  }

  switch (version) {
    case kFieldEncryptionV2: {
      if (record_index != 0) {
        return Fail(EncryptionError::kUnsupportedType,
                    "Field-encryption format 2 has no record index");
      }
      auto root_offset = ReadScalar<uoffset_t>(buffer);
      if (root_offset >= buffer_size) {
        return Fail(EncryptionError::kInvalidBuffer,
                    "Root offset out of bounds");
      }
      return internal::ProcessTable(buffer, buffer_size, root_table,
                                    schema_root, root_offset, ctx, encrypt);
    }
    case kFieldEncryptionV3:
      return CipherBufferV3(buffer, buffer_size, schema_root, ctx,
                            record_index);
    default:
      return Fail(EncryptionError::kUnsupportedType,
                  "Unknown field-encryption format " +
                      std::to_string(static_cast<int>(version)));
  }
}

// The encrypted instances of a buffer (the format-3 walk, dry run), in
// buffer order. Refuses overlapping instances.
EncryptionResult CollectEncryptedSpans(uint8_t* buffer, size_t buffer_size,
                                       const uint8_t* schema,
                                       size_t schema_size,
                                       std::map<uint64_t, uint64_t>* spans,
                                       bool all_fields = false) {
  if (!buffer || buffer_size < sizeof(uoffset_t) ||
      buffer_size > static_cast<size_t>(FLATBUFFERS_MAX_BUFFER_SIZE)) {
    return Fail(EncryptionError::kInvalidBuffer, "Invalid buffer");
  }
  if (!schema || schema_size == 0) {
    return Fail(EncryptionError::kInvalidSchema, "Invalid schema");
  }
  Verifier verifier(schema, schema_size);
  if (!reflection::VerifySchemaBuffer(verifier)) {
    return Fail(EncryptionError::kInvalidSchema,
                "Schema is not a valid binary schema (.bfbs)");
  }
  auto schema_root = reflection::GetSchema(schema);
  auto root_object = schema_root->root_table();
  if (!root_object) {
    return Fail(EncryptionError::kInvalidSchema, "No root table in schema");
  }
  std::set<const reflection::Object*> seen;
  auto result = ValidateObject(schema_root, root_object, &seen);
  if (!result.ok()) return result;

  CipherV3 c;
  c.buf = buffer;
  c.size = buffer_size;
  c.schema = schema_root;
  c.apply = false;
  c.spans = spans;
  c.all_fields = all_fields;
  const uint64_t root = ReadScalar<uoffset_t>(buffer);
  if (!InBounds(c, root, sizeof(soffset_t))) {
    return Fail(EncryptionError::kInvalidBuffer, "Root offset out of bounds");
  }
  result = WalkTable(c, root_object, root, 0);
  if (!result.ok()) return result;
  uint64_t end = 0;
  for (const auto& span : *spans) {
    if (span.first < end) {
      return Fail(
          EncryptionError::kInvalidBuffer,
          "Encrypted fields overlap at offset " + std::to_string(span.first));
    }
    if (c.readable.count(span.first)) {
      return Fail(EncryptionError::kInvalidBuffer,
                  "An encrypted field shares its value with a readable one at "
                  "offset " + std::to_string(span.first));
    }
    end = span.first + span.second;
  }
  return EncryptionResult::Success();
}

EncryptionResult CipherBufferAuthenticated(
    bool encrypt, uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, const EncryptionContext& ctx, uint32_t record_index,
    const uint8_t* nonce_start, const uint8_t* aad, size_t aad_size,
    uint8_t* auth_tag) {
  if (!ctx.IsValid()) {
    return Fail(EncryptionError::kInvalidKey, "Invalid encryption key");
  }
  if (!nonce_start || !auth_tag || (!aad && aad_size)) {
    return Fail(EncryptionError::kInvalidKey,
                "AES-256-GCM needs a 12-byte nonce start and a 16-byte tag");
  }
  std::map<uint64_t, uint64_t> spans;
  auto result =
      CollectEncryptedSpans(buffer, buffer_size, schema, schema_size, &spans);
  if (!result.ok()) return result;

  // Message: the encrypted instances in buffer order. Additional data: the
  // buffer with those bytes zeroed, then the caller's aad.
  std::vector<uint8_t> message;
  std::vector<uint8_t> additional(buffer, buffer + buffer_size);
  for (const auto& span : spans) {
    const size_t start = static_cast<size_t>(span.first);
    const size_t len = static_cast<size_t>(span.second);
    message.insert(message.end(), buffer + start, buffer + start + len);
    memset(additional.data() + start, 0, len);
  }
  if (aad_size) additional.insert(additional.end(), aad, aad + aad_size);

  // Record key: HKDF-SHA256(key, no salt, "flatbuffers-buffer-gcm" ||
  // BE32(record_index)), separate from format 3's AES-CTR record key.
  uint8_t info[26] = "flatbuffers-buffer-gcm";
  info[22] = static_cast<uint8_t>((record_index >> 24) & 0xFF);
  info[23] = static_cast<uint8_t>((record_index >> 16) & 0xFF);
  info[24] = static_cast<uint8_t>((record_index >> 8) & 0xFF);
  info[25] = static_cast<uint8_t>(record_index & 0xFF);
  uint8_t key[kEncryptionKeySize];
  internal::DeriveKey(ctx.GetKey(), kEncryptionKeySize, info, sizeof(info), key,
                      kEncryptionKeySize);
  uint8_t nonce[kAESGCMNonceSize];
  DeriveRecordNonce(nonce_start, record_index, nonce);
  const bool ok =
      encrypt ? AesGcmEncrypt(key, nonce, additional.data(), additional.size(),
                              message.data(), message.size(), auth_tag)
              : AesGcmDecrypt(key, nonce, additional.data(), additional.size(),
                              message.data(), message.size(), auth_tag);
  SecureClear(key, sizeof(key));
  if (!ok) {
    SecureClear(message.data(), message.size());
    return encrypt ? Fail(EncryptionError::kCryptoError,
                          "AES-256-GCM encryption failed")
                   : Fail(EncryptionError::kSignatureInvalid,
                          "AES-256-GCM authentication failed: the buffer, "
                          "its aad or AUTH_TAG was modified, or the key is "
                          "wrong");
  }
  size_t pos = 0;
  for (const auto& span : spans) {
    const size_t len = static_cast<size_t>(span.second);
    memcpy(buffer + static_cast<size_t>(span.first), message.data() + pos, len);
    pos += len;
  }
  SecureClear(message.data(), message.size());
  return EncryptionResult::Success();
}

}  // namespace

bool DeriveEncSessionKey(KeyDerivationFunction kdf,
                         const uint8_t* shared_secret,
                         size_t shared_secret_size, const uint8_t* context,
                         size_t context_size, uint8_t* session_key) {
  return DeriveKeyWithKDF(kdf, shared_secret, shared_secret_size, nullptr, 0,
                          context, context_size, session_key,
                          kEncryptionKeySize);
}

EncryptionResult GetEncryptedSpans(
    const uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, std::vector<std::pair<uint32_t, uint32_t>>* spans,
    bool all_fields) {
  if (!spans) return Fail(EncryptionError::kInvalidBuffer, "No output");
  std::map<uint64_t, uint64_t> found;
  // The dry run never writes to the buffer.
  auto result = CollectEncryptedSpans(const_cast<uint8_t*>(buffer), buffer_size,
                                      schema, schema_size, &found, all_fields);
  if (!result.ok()) return result;
  spans->clear();
  for (const auto& span : found) {
    spans->emplace_back(static_cast<uint32_t>(span.first),
                        static_cast<uint32_t>(span.second));
  }
  return EncryptionResult::Success();
}

EncryptionResult EncryptBufferAuthenticated(
    uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, const EncryptionContext& ctx, uint32_t record_index,
    const uint8_t* nonce_start, const uint8_t* aad, size_t aad_size,
    uint8_t* auth_tag) {
  return CipherBufferAuthenticated(true, buffer, buffer_size, schema,
                                   schema_size, ctx, record_index, nonce_start,
                                   aad, aad_size, auth_tag);
}

EncryptionResult DecryptBufferAuthenticated(
    uint8_t* buffer, size_t buffer_size, const uint8_t* schema,
    size_t schema_size, const EncryptionContext& ctx, uint32_t record_index,
    const uint8_t* nonce_start, const uint8_t* aad, size_t aad_size,
    const uint8_t* auth_tag) {
  return CipherBufferAuthenticated(
      false, buffer, buffer_size, schema, schema_size, ctx, record_index,
      nonce_start, aad, aad_size, const_cast<uint8_t*>(auth_tag));
}

EncryptionResult EncryptBuffer(
    uint8_t* buffer, size_t buffer_size,
    const uint8_t* schema, size_t schema_size,
    const EncryptionContext& ctx, uint32_t record_index, uint8_t version) {
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx,
                      record_index, version, true);
}

EncryptionResult DecryptBuffer(
    uint8_t* buffer, size_t buffer_size,
    const uint8_t* schema, size_t schema_size,
    const EncryptionContext& ctx, uint32_t record_index, uint8_t version) {
  // AES-CTR is its own inverse, and the walk reads only bytes it never
  // encrypts (offsets, vtables, lengths, union types).
  return CipherBuffer(buffer, buffer_size, schema, schema_size, ctx,
                      record_index, version, false);
}

}  // namespace flatbuffers
