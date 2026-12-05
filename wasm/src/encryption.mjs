/**
 * encryption.mjs - Encryption module wrapping flatc-wasm crypto functions
 *
 * Provides high-level JS APIs around the WASM cryptographic operations.
 */

import createFlatcModule from '../dist/flatc-wasm.js';

// =============================================================================
// Constants
// =============================================================================

export const KEY_SIZE = 32;
export const IV_SIZE = 16;
export const NONCE_SIZE = 12;
export const SHA256_SIZE = 32;
export const HMAC_SIZE = 32;
export const X25519_PRIVATE_KEY_SIZE = 32;
export const X25519_PUBLIC_KEY_SIZE = 32;
export const SECP256K1_PRIVATE_KEY_SIZE = 32;
export const SECP256K1_PUBLIC_KEY_SIZE = 33;
export const P384_PRIVATE_KEY_SIZE = 48;
export const P384_PUBLIC_KEY_SIZE = 49;
export const ED25519_PRIVATE_KEY_SIZE = 64;
export const ED25519_PUBLIC_KEY_SIZE = 32;
export const ED25519_SIGNATURE_SIZE = 64;

/**
 * Buffer field-encryption formats (EncryptionHeader.version).
 * 2 (legacy): each (encrypted) field's key and IV come from its field id and
 *   record index only, so equal-id fields in nested tables of one buffer share
 *   a key stream. Decrypt existing data only.
 * 3: buffer key K = HKDF-SHA256(session key, no salt,
 *   "flatbuffers-buffer-v3" || BE32(recordIndex)); each encrypted instance is
 *   AES-256-CTR with K and the IV BE32(position of its first byte) || 12 zero
 *   bytes, so every instance has its own key stream.
 */
export const FIELD_ENCRYPTION_V2 = 2;
export const FIELD_ENCRYPTION_V3 = 3;
export const FIELD_ENCRYPTION_VERSION = FIELD_ENCRYPTION_V3;

function checkFormatVersion(version) {
  if (version !== FIELD_ENCRYPTION_V2 && version !== FIELD_ENCRYPTION_V3) {
    throw new CryptoError(
      `Unsupported field-encryption format ${version}: expected ${FIELD_ENCRYPTION_V2} or ${FIELD_ENCRYPTION_V3}`,
      CryptoErrorCode.INVALID_INPUT
    );
  }
  return version;
}

/**
 * Format-3 IV of the encrypted instance whose first byte is at `position` in
 * the buffer: BE32(position) followed by 12 zero bytes.
 * @param {number} position
 * @returns {Uint8Array}
 */
export function fieldInstanceIV(position) {
  if (!Number.isInteger(position) || position < 0 || position > 0xFFFFFFFF) {
    throw new CryptoError('position must be a 32-bit unsigned integer', CryptoErrorCode.INVALID_INPUT);
  }
  const iv = new Uint8Array(IV_SIZE);
  new DataView(iv.buffer).setUint32(0, position);
  return iv;
}

// =============================================================================
// Error Handling
// =============================================================================

export const CryptoErrorCode = {
  UNINITIALIZED: 'UNINITIALIZED',
  INVALID_KEY: 'INVALID_KEY',
  INVALID_IV: 'INVALID_IV',
  INVALID_INPUT: 'INVALID_INPUT',
  WASM_ERROR: 'WASM_ERROR',
  KEY_GENERATION_FAILED: 'KEY_GENERATION_FAILED',
  ECDH_FAILED: 'ECDH_FAILED',
  SIGN_FAILED: 'SIGN_FAILED',
  VERIFY_FAILED: 'VERIFY_FAILED',
  AUTHENTICATION_FAILED: 'AUTHENTICATION_FAILED',
  ALLOCATION_FAILED: 'ALLOCATION_FAILED',
};

export class CryptoError extends Error {
  constructor(message, code = CryptoErrorCode.WASM_ERROR) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

// =============================================================================
// Module State
// =============================================================================

let _module = null;

function ensureInit() {
  if (!_module) {
    throw new CryptoError(
      'Encryption module not initialized. Call loadEncryptionWasm() first.',
      CryptoErrorCode.UNINITIALIZED
    );
  }
}

export async function loadEncryptionWasm() {
  if (_module) return;
  _module = await createFlatcModule();
}

export function isInitialized() {
  return _module !== null;
}

/**
 * Run fn() with the crypto functions bound to an already-instantiated
 * flatc-wasm module when loadEncryptionWasm() has not loaded one. The binding
 * lasts only for the call, so it never changes isInitialized() for callers.
 * FlatcRunner uses this to run its encryption methods on its own module.
 * WASM objects created inside fn (EncryptionContext) must be destroyed inside fn.
 * @param {object} module - A flatc-wasm Emscripten module.
 * @param {() => T} fn
 * @returns {T}
 * @template T
 */
export function withEncryptionModule(module, fn) {
  if (_module) return fn();
  _module = module;
  try {
    return fn();
  } finally {
    _module = null;
  }
}

export function hasCryptopp() {
  ensureInit();
  return _module._wasm_crypto_has_cryptopp() === 1;
}

export function getVersion() {
  ensureInit();
  const ptr = _module._wasm_crypto_get_version();
  return _module.UTF8ToString(ptr);
}

// =============================================================================
// WASM Memory Helpers
// =============================================================================

function walloc(size) {
  const ptr = _module._wasm_crypto_alloc(Math.max(size, 1));
  if (!ptr) throw new CryptoError('WASM allocation failed', CryptoErrorCode.ALLOCATION_FAILED);
  return ptr;
}

function wfree(ptr) { _module._wasm_crypto_dealloc(ptr); }
function wfreeSecure(ptr, size) { _module._wasm_crypto_dealloc_secure(ptr, size); }
function wwrite(ptr, data) { _module.HEAPU8.set(data, ptr); }
function wread(ptr, size) { return _module.HEAPU8.slice(ptr, ptr + size); }

// =============================================================================
// Utility Functions
// =============================================================================

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

function getRandomBytes(size) {
  const bytes = new Uint8Array(size);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

// =============================================================================
// SHA-256
// =============================================================================

export function sha256(data) {
  ensureInit();
  if (!(data instanceof Uint8Array)) throw new CryptoError('Data must be Uint8Array', CryptoErrorCode.INVALID_INPUT);

  const dataPtr = walloc(data.length);
  const hashPtr = walloc(SHA256_SIZE);
  try {
    if (data.length > 0) wwrite(dataPtr, data);
    _module._wasm_crypto_sha256(dataPtr, data.length, hashPtr);
    return wread(hashPtr, SHA256_SIZE);
  } finally {
    wfree(dataPtr);
    wfree(hashPtr);
  }
}

// =============================================================================
// HMAC-SHA256 (built on WASM SHA-256)
// =============================================================================

export function hmacSha256(key, data) {
  if (!(key instanceof Uint8Array)) throw new CryptoError('Key must be Uint8Array', CryptoErrorCode.INVALID_INPUT);
  if (!(data instanceof Uint8Array)) throw new CryptoError('Data must be Uint8Array', CryptoErrorCode.INVALID_INPUT);

  const BLOCK = 64;
  let k = key.length > BLOCK ? sha256(key) : key;
  const padded = new Uint8Array(BLOCK);
  padded.set(k);

  const ipad = new Uint8Array(BLOCK);
  const opad = new Uint8Array(BLOCK);
  for (let i = 0; i < BLOCK; i++) {
    ipad[i] = padded[i] ^ 0x36;
    opad[i] = padded[i] ^ 0x5c;
  }

  const inner = new Uint8Array(BLOCK + data.length);
  inner.set(ipad, 0);
  inner.set(data, BLOCK);
  const innerHash = sha256(inner);

  const outer = new Uint8Array(BLOCK + SHA256_SIZE);
  outer.set(opad, 0);
  outer.set(innerHash, BLOCK);
  return sha256(outer);
}

export function hmacSha256Verify(key, data, mac) {
  const computed = hmacSha256(key, data);
  if (computed.length !== mac.length) return false;
  let r = 0;
  for (let i = 0; i < computed.length; i++) r |= computed[i] ^ mac[i];
  return r === 0;
}

// =============================================================================
// HKDF
// =============================================================================

export function hkdf(ikm, salt, info, length) {
  ensureInit();
  if (!(ikm instanceof Uint8Array)) throw new CryptoError('IKM must be Uint8Array', CryptoErrorCode.INVALID_INPUT);

  const ikmPtr = walloc(ikm.length);
  const saltPtr = salt ? walloc(salt.length) : 0;
  const infoPtr = info ? walloc(info.length) : 0;
  const okmPtr = walloc(length);

  try {
    wwrite(ikmPtr, ikm);
    if (salt && salt.length > 0) wwrite(saltPtr, salt);
    if (info && info.length > 0) wwrite(infoPtr, info);

    _module._wasm_crypto_hkdf(
      ikmPtr, ikm.length,
      saltPtr, salt ? salt.length : 0,
      infoPtr, info ? info.length : 0,
      okmPtr, length
    );
    return wread(okmPtr, length);
  } finally {
    wfree(ikmPtr);
    if (saltPtr) wfree(saltPtr);
    if (infoPtr) wfree(infoPtr);
    wfree(okmPtr);
  }
}

// =============================================================================
// IV Tracking
// =============================================================================

const _ivTracker = new Map();

function trackIV(key, iv) {
  const kh = bytesToHex(key);
  if (!_ivTracker.has(kh)) _ivTracker.set(kh, new Set());
  const ivSet = _ivTracker.get(kh);
  const ih = bytesToHex(iv);
  if (ivSet.has(ih) && typeof console !== 'undefined' && console.warn) {
    console.warn(`[SECURITY] IV reuse detected for key ${kh.substring(0, 8)}...`);
  }
  ivSet.add(ih);
}

export function clearIVTracking(key) {
  _ivTracker.delete(bytesToHex(key));
}

export function clearAllIVTracking() {
  _ivTracker.clear();
}

// =============================================================================
// Nonce Generation and Derivation
// =============================================================================

export function generateNonceStart() {
  return getRandomBytes(NONCE_SIZE);
}

export function deriveNonce(nonceStart, recordIndex) {
  if (!(nonceStart instanceof Uint8Array) || nonceStart.length !== NONCE_SIZE) {
    throw new CryptoError('nonceStart must be a 12-byte Uint8Array', CryptoErrorCode.INVALID_INPUT);
  }

  const result = new Uint8Array(nonceStart);
  let idx = typeof recordIndex === 'bigint' ? recordIndex : BigInt(recordIndex);

  let carry = 0n;
  for (let i = 11; i >= 0; i--) {
    const sum = BigInt(result[i]) + (idx & 0xFFn) + carry;
    result[i] = Number(sum & 0xFFn);
    carry = sum >> 8n;
    idx >>= 8n;
  }
  return result;
}

// =============================================================================
// AES-256-CTR Encryption (In-Place)
// =============================================================================

function validateInputs(data, key, iv) {
  if (!(data instanceof Uint8Array)) throw new CryptoError('Data must be Uint8Array', CryptoErrorCode.INVALID_INPUT);
  if (!(key instanceof Uint8Array)) throw new CryptoError('Key must be Uint8Array', CryptoErrorCode.INVALID_KEY);
  if (!(iv instanceof Uint8Array)) throw new CryptoError('IV must be Uint8Array', CryptoErrorCode.INVALID_IV);
  if (key.length !== KEY_SIZE) throw new CryptoError(`Key must be ${KEY_SIZE} bytes, got ${key.length}`, CryptoErrorCode.INVALID_KEY);
  if (iv.length !== IV_SIZE) throw new CryptoError(`IV must be ${IV_SIZE} bytes, got ${iv.length}`, CryptoErrorCode.INVALID_IV);
}

export function encryptBytes(data, key, iv) {
  ensureInit();
  validateInputs(data, key, iv);
  if (data.length === 0) return;

  trackIV(key, iv);

  const keyPtr = walloc(KEY_SIZE);
  const ivPtr = walloc(IV_SIZE);
  const dataPtr = walloc(data.length);
  try {
    wwrite(keyPtr, key);
    wwrite(ivPtr, iv);
    wwrite(dataPtr, data);
    const r = _module._wasm_crypto_encrypt_bytes(keyPtr, ivPtr, dataPtr, data.length);
    if (r !== 0) throw new CryptoError('Encryption failed', CryptoErrorCode.WASM_ERROR);
    data.set(wread(dataPtr, data.length));
  } finally {
    wfreeSecure(keyPtr, KEY_SIZE);
    wfree(ivPtr);
    wfree(dataPtr);
  }
}

export function decryptBytes(data, key, iv) {
  ensureInit();
  validateInputs(data, key, iv);
  if (data.length === 0) return;

  const keyPtr = walloc(KEY_SIZE);
  const ivPtr = walloc(IV_SIZE);
  const dataPtr = walloc(data.length);
  try {
    wwrite(keyPtr, key);
    wwrite(ivPtr, iv);
    wwrite(dataPtr, data);
    const r = _module._wasm_crypto_decrypt_bytes(keyPtr, ivPtr, dataPtr, data.length);
    if (r !== 0) throw new CryptoError('Decryption failed', CryptoErrorCode.WASM_ERROR);
    data.set(wread(dataPtr, data.length));
  } finally {
    wfreeSecure(keyPtr, KEY_SIZE);
    wfree(ivPtr);
    wfree(dataPtr);
  }
}

// =============================================================================
// Non-Destructive Encryption
// =============================================================================

export function encryptBytesCopy(plaintext, key, iv) {
  if (!(plaintext instanceof Uint8Array)) throw new CryptoError('Data must be Uint8Array', CryptoErrorCode.INVALID_INPUT);
  if (!iv) iv = getRandomBytes(IV_SIZE);
  const ciphertext = new Uint8Array(plaintext);
  encryptBytes(ciphertext, key, iv);
  return { ciphertext, iv };
}

export function decryptBytesCopy(ciphertext, key, iv) {
  const plaintext = new Uint8Array(ciphertext);
  decryptBytes(plaintext, key, iv);
  return plaintext;
}

// =============================================================================
// Authenticated Encryption (AES-256-CTR + HMAC-SHA256)
// =============================================================================

export function encryptAuthenticated(plaintext, key, aad) {
  const iv = getRandomBytes(IV_SIZE);
  const ct = new Uint8Array(plaintext);
  encryptBytes(ct, key, iv);

  const macLen = IV_SIZE + ct.length + (aad ? aad.length : 0);
  const macInput = new Uint8Array(macLen);
  macInput.set(iv, 0);
  macInput.set(ct, IV_SIZE);
  if (aad) macInput.set(aad, IV_SIZE + ct.length);
  const mac = hmacSha256(key, macInput);

  const out = new Uint8Array(IV_SIZE + ct.length + HMAC_SIZE);
  out.set(iv, 0);
  out.set(ct, IV_SIZE);
  out.set(mac, IV_SIZE + ct.length);
  return out;
}

export function decryptAuthenticated(message, key, aad) {
  if (message.length < IV_SIZE + HMAC_SIZE) {
    throw new CryptoError('Message too short', CryptoErrorCode.INVALID_INPUT);
  }
  const iv = message.slice(0, IV_SIZE);
  const ct = message.slice(IV_SIZE, message.length - HMAC_SIZE);
  const mac = message.slice(message.length - HMAC_SIZE);

  const macLen = IV_SIZE + ct.length + (aad ? aad.length : 0);
  const macInput = new Uint8Array(macLen);
  macInput.set(iv, 0);
  macInput.set(ct, IV_SIZE);
  if (aad) macInput.set(aad, IV_SIZE + ct.length);

  if (!hmacSha256Verify(key, macInput, mac)) {
    throw new CryptoError('MAC verification failed', CryptoErrorCode.AUTHENTICATION_FAILED);
  }

  const pt = new Uint8Array(ct);
  decryptBytes(pt, key, iv);
  return pt;
}

// =============================================================================
// X25519 Key Exchange
// =============================================================================

export function x25519GenerateKeyPair(existingPrivateKey) {
  ensureInit();
  const privPtr = walloc(X25519_PRIVATE_KEY_SIZE);
  const pubPtr = walloc(X25519_PUBLIC_KEY_SIZE);
  try {
    if (existingPrivateKey) wwrite(privPtr, existingPrivateKey);
    const r = _module._wasm_crypto_x25519_generate_keypair(privPtr, pubPtr);
    if (r !== 0) throw new CryptoError('X25519 key generation failed', CryptoErrorCode.KEY_GENERATION_FAILED);
    return {
      privateKey: wread(privPtr, X25519_PRIVATE_KEY_SIZE),
      publicKey: wread(pubPtr, X25519_PUBLIC_KEY_SIZE),
    };
  } finally {
    wfreeSecure(privPtr, X25519_PRIVATE_KEY_SIZE);
    wfree(pubPtr);
  }
}

export function x25519SharedSecret(privateKey, publicKey) {
  ensureInit();
  const privPtr = walloc(X25519_PRIVATE_KEY_SIZE);
  const pubPtr = walloc(X25519_PUBLIC_KEY_SIZE);
  const secPtr = walloc(32);
  try {
    wwrite(privPtr, privateKey);
    wwrite(pubPtr, publicKey);
    const r = _module._wasm_crypto_x25519_shared_secret(privPtr, pubPtr, secPtr);
    if (r !== 0) throw new CryptoError('X25519 ECDH failed', CryptoErrorCode.ECDH_FAILED);
    return wread(secPtr, 32);
  } finally {
    wfreeSecure(privPtr, X25519_PRIVATE_KEY_SIZE);
    wfree(pubPtr);
    wfreeSecure(secPtr, 32);
  }
}

export function x25519DeriveKey(sharedSecret, context) {
  const info = context ? new TextEncoder().encode(context) : null;
  return hkdf(sharedSecret, null, info, KEY_SIZE);
}

// =============================================================================
// secp256k1 Key Exchange & Signatures
// =============================================================================

export function secp256k1GenerateKeyPair() {
  ensureInit();
  const privPtr = walloc(SECP256K1_PRIVATE_KEY_SIZE);
  const pubPtr = walloc(SECP256K1_PUBLIC_KEY_SIZE);
  try {
    const r = _module._wasm_crypto_secp256k1_generate_keypair(privPtr, pubPtr);
    if (r !== 0) throw new CryptoError('secp256k1 key generation failed', CryptoErrorCode.KEY_GENERATION_FAILED);
    return {
      privateKey: wread(privPtr, SECP256K1_PRIVATE_KEY_SIZE),
      publicKey: wread(pubPtr, SECP256K1_PUBLIC_KEY_SIZE),
    };
  } finally {
    wfreeSecure(privPtr, SECP256K1_PRIVATE_KEY_SIZE);
    wfree(pubPtr);
  }
}

export function secp256k1SharedSecret(privateKey, publicKey) {
  ensureInit();
  const privPtr = walloc(SECP256K1_PRIVATE_KEY_SIZE);
  const pubPtr = walloc(publicKey.length);
  const secPtr = walloc(32);
  try {
    wwrite(privPtr, privateKey);
    wwrite(pubPtr, publicKey);
    const r = _module._wasm_crypto_secp256k1_shared_secret(privPtr, pubPtr, publicKey.length, secPtr);
    if (r !== 0) throw new CryptoError('secp256k1 ECDH failed', CryptoErrorCode.ECDH_FAILED);
    return wread(secPtr, 32);
  } finally {
    wfreeSecure(privPtr, SECP256K1_PRIVATE_KEY_SIZE);
    wfree(pubPtr);
    wfreeSecure(secPtr, 32);
  }
}

export function secp256k1DeriveKey(sharedSecret, context) {
  const info = context ? new TextEncoder().encode(context) : null;
  return hkdf(sharedSecret, null, info, KEY_SIZE);
}

export function secp256k1Sign(privateKey, data) {
  ensureInit();
  const privPtr = walloc(SECP256K1_PRIVATE_KEY_SIZE);
  const dataPtr = walloc(data.length);
  const sigPtr = walloc(72);
  const sizePtr = walloc(4);
  try {
    wwrite(privPtr, privateKey);
    wwrite(dataPtr, data);
    _module.setValue(sizePtr, 0, 'i32');
    const r = _module._wasm_crypto_secp256k1_sign(privPtr, dataPtr, data.length, sigPtr, sizePtr);
    if (r !== 0) throw new CryptoError('secp256k1 sign failed', CryptoErrorCode.SIGN_FAILED);
    const sigSize = _module.getValue(sizePtr, 'i32');
    return wread(sigPtr, sigSize);
  } finally {
    wfreeSecure(privPtr, SECP256K1_PRIVATE_KEY_SIZE);
    wfree(dataPtr);
    wfree(sigPtr);
    wfree(sizePtr);
  }
}

export function secp256k1Verify(publicKey, data, signature) {
  ensureInit();
  const pubPtr = walloc(publicKey.length);
  const dataPtr = walloc(data.length);
  const sigPtr = walloc(signature.length);
  try {
    wwrite(pubPtr, publicKey);
    wwrite(dataPtr, data);
    wwrite(sigPtr, signature);
    return _module._wasm_crypto_secp256k1_verify(
      pubPtr, publicKey.length, dataPtr, data.length, sigPtr, signature.length
    ) === 0;
  } finally {
    wfree(pubPtr);
    wfree(dataPtr);
    wfree(sigPtr);
  }
}

// =============================================================================
// P-256 Key Exchange & Signatures (Web Crypto)
// =============================================================================

const subtle = globalThis.crypto?.subtle;

export async function p256GenerateKeyPairAsync() {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  return {
    privateKey: new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey)),
    publicKey: new Uint8Array(await subtle.exportKey('raw', kp.publicKey)),
  };
}

export async function p256SharedSecretAsync(privateKeyPKCS8, publicKeyRaw) {
  const priv = await subtle.importKey('pkcs8', privateKeyPKCS8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = await subtle.importKey('raw', publicKeyRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256));
}

export function p256DeriveKey(sharedSecret, context) {
  const info = context ? new TextEncoder().encode(context) : null;
  return hkdf(sharedSecret, null, info, KEY_SIZE);
}

export async function p256SignAsync(privateKeyPKCS8, data) {
  const key = await subtle.importKey('pkcs8', privateKeyPKCS8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data));
}

export async function p256VerifyAsync(publicKeyRaw, data, signature) {
  const key = await subtle.importKey('raw', publicKeyRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, data);
}

// =============================================================================
// P-384 Key Exchange & Signatures (Web Crypto)
// =============================================================================

export async function p384GenerateKeyPairAsync() {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
  return {
    privateKey: new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey)),
    publicKey: new Uint8Array(await subtle.exportKey('raw', kp.publicKey)),
  };
}

export async function p384SharedSecretAsync(privateKeyPKCS8, publicKeyRaw) {
  const priv = await subtle.importKey('pkcs8', privateKeyPKCS8, { name: 'ECDH', namedCurve: 'P-384' }, false, ['deriveBits']);
  const pub = await subtle.importKey('raw', publicKeyRaw, { name: 'ECDH', namedCurve: 'P-384' }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 384));
}

export function p384DeriveKey(sharedSecret, context) {
  const info = context ? new TextEncoder().encode(context) : null;
  return hkdf(sharedSecret, null, info, KEY_SIZE);
}

export async function p384SignAsync(privateKeyPKCS8, data) {
  const key = await subtle.importKey('pkcs8', privateKeyPKCS8, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign']);
  return new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, key, data));
}

export async function p384VerifyAsync(publicKeyRaw, data, signature) {
  const key = await subtle.importKey('raw', publicKeyRaw, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, signature, data);
}

// =============================================================================
// Ed25519 Signatures
// =============================================================================

export function ed25519GenerateKeyPair() {
  ensureInit();
  const privPtr = walloc(ED25519_PRIVATE_KEY_SIZE);
  const pubPtr = walloc(ED25519_PUBLIC_KEY_SIZE);
  try {
    const r = _module._wasm_crypto_ed25519_generate_keypair(privPtr, pubPtr);
    if (r !== 0) throw new CryptoError('Ed25519 key generation failed', CryptoErrorCode.KEY_GENERATION_FAILED);
    return {
      privateKey: wread(privPtr, ED25519_PRIVATE_KEY_SIZE),
      publicKey: wread(pubPtr, ED25519_PUBLIC_KEY_SIZE),
    };
  } finally {
    wfreeSecure(privPtr, ED25519_PRIVATE_KEY_SIZE);
    wfree(pubPtr);
  }
}

export function ed25519Sign(privateKey, data) {
  ensureInit();
  const privPtr = walloc(ED25519_PRIVATE_KEY_SIZE);
  const dataPtr = walloc(data.length);
  const sigPtr = walloc(ED25519_SIGNATURE_SIZE);
  try {
    wwrite(privPtr, privateKey);
    wwrite(dataPtr, data);
    const r = _module._wasm_crypto_ed25519_sign(privPtr, dataPtr, data.length, sigPtr);
    if (r !== 0) throw new CryptoError('Ed25519 sign failed', CryptoErrorCode.SIGN_FAILED);
    return wread(sigPtr, ED25519_SIGNATURE_SIZE);
  } finally {
    wfreeSecure(privPtr, ED25519_PRIVATE_KEY_SIZE);
    wfree(dataPtr);
    wfree(sigPtr);
  }
}

export function ed25519Verify(publicKey, data, signature) {
  ensureInit();
  const pubPtr = walloc(ED25519_PUBLIC_KEY_SIZE);
  const dataPtr = walloc(data.length);
  const sigPtr = walloc(ED25519_SIGNATURE_SIZE);
  try {
    wwrite(pubPtr, publicKey);
    wwrite(dataPtr, data);
    wwrite(sigPtr, signature);
    return _module._wasm_crypto_ed25519_verify(pubPtr, dataPtr, data.length, sigPtr) === 0;
  } finally {
    wfree(pubPtr);
    wfree(dataPtr);
    wfree(sigPtr);
  }
}

// =============================================================================
// SDS ENC 1.0.3 post-quantum path (KEMs, KDFs, AES-256-GCM)
// =============================================================================

/** ENC KeyExchange wire values (SDS ENC 1.0.3). */
export const KeyExchange = Object.freeze({
  X25519: 0,
  Secp256k1: 1,
  P256: 2,
  X25519_MLKEM768: 3,
  MLKEM768: 4,
  MLKEM1024: 5,
});

/** ENC SymmetricAlgo wire values. */
export const SymmetricAlgo = Object.freeze({ AES_256_CTR: 0, AES_256_GCM: 1 });

/** ENC KDF wire values. */
export const KDF = Object.freeze({ HKDF_SHA256: 0, HKDF_SHA384: 1, SHAKE256: 2 });

export const AES_GCM_NONCE_SIZE = 12;
export const AES_GCM_TAG_SIZE = 16;
export const KEM_SHARED_SECRET_SIZE = 32;
export const MLKEM_SEED_SIZE = 64;
export const MLKEM768_PUBLIC_KEY_SIZE = 1184;
export const MLKEM768_CIPHERTEXT_SIZE = 1088;
export const MLKEM1024_PUBLIC_KEY_SIZE = 1568;
export const MLKEM1024_CIPHERTEXT_SIZE = 1568;
export const X25519_MLKEM768_SEED_SIZE = 32;
export const X25519_MLKEM768_PUBLIC_KEY_SIZE = 1216;
/** X-Wing combiner label `\.//^\` (Go 1.26 crypto/hpke.MLKEM768X25519). */
export const XWING_LABEL = Object.freeze([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);

function kemError(fallback) {
  const message = _module._wasm_crypto_kem_error ? _module.UTF8ToString(_module._wasm_crypto_kem_error()) : '';
  return new CryptoError(message || fallback, CryptoErrorCode.WASM_ERROR);
}

function toBytes(value, name) {
  if (value === undefined || value === null) return new Uint8Array(0);
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (value instanceof Uint8Array) return value;
  throw new CryptoError(`${name} must be a Uint8Array or string`, CryptoErrorCode.INVALID_INPUT);
}

// Run fn with each input copied into WASM memory; frees everything after.
function withWasmBytes(inputs, fn) {
  const ptrs = [];
  try {
    for (const bytes of inputs) {
      const ptr = walloc(bytes.length);
      if (bytes.length) wwrite(ptr, bytes);
      ptrs.push(ptr);
    }
    return fn(...ptrs);
  } finally {
    inputs.forEach((bytes, i) => { if (ptrs[i] !== undefined) wfreeSecure(ptrs[i], Math.max(bytes.length, 1)); });
  }
}

/** True when this flatc-wasm build has the SDS ENC 1.0.3 post-quantum path. */
export function hasPostQuantum() {
  ensureInit();
  return typeof _module._wasm_crypto_has_pqc === 'function' && _module._wasm_crypto_has_pqc() === 1;
}

/**
 * Sizes of a KEM key exchange (KeyExchange.X25519_MLKEM768, MLKEM768,
 * MLKEM1024): private key (seed), public key, KEM ciphertext, encapsulation
 * randomness.
 */
export function kemSizes(keyExchange) {
  ensureInit();
  const out = walloc(16);
  try {
    if (_module._wasm_crypto_kem_sizes(keyExchange, out) !== 0) {
      throw new CryptoError(`KeyExchange ${keyExchange} is not a KEM`, CryptoErrorCode.INVALID_INPUT);
    }
    const v = new Uint32Array(wread(out, 16).buffer);
    return { privateKey: v[0], publicKey: v[1], ciphertext: v[2], randomness: v[3] };
  } finally {
    wfree(out);
  }
}

/**
 * KEM key pair from a seed: 64 bytes (d || z) for ML-KEM, the 32-byte X-Wing
 * seed of Go's hpke.MLKEM768X25519() for X25519_MLKEM768. The private key is
 * the seed. The X25519_MLKEM768 public key is X25519 (32) || ML-KEM-768 (1184).
 */
export function kemKeyPairFromSeed(keyExchange, seed) {
  const sizes = kemSizes(keyExchange);
  if (!(seed instanceof Uint8Array) || seed.length !== sizes.privateKey) {
    throw new CryptoError(`Seed must be ${sizes.privateKey} bytes`, CryptoErrorCode.INVALID_KEY);
  }
  const pkPtr = walloc(sizes.publicKey);
  try {
    withWasmBytes([seed], (seedPtr) => {
      if (_module._wasm_crypto_kem_keypair_from_seed(keyExchange, seedPtr, seed.length, pkPtr) !== 0) {
        throw kemError('KEM key generation failed');
      }
    });
    return { privateKey: new Uint8Array(seed), publicKey: wread(pkPtr, sizes.publicKey) };
  } finally {
    wfree(pkPtr);
  }
}

/** KEM key pair from fresh randomness. */
export function kemGenerateKeyPair(keyExchange) {
  const sizes = kemSizes(keyExchange);
  _module._wasm_crypto_inject_entropy && withWasmBytes([getRandomBytes(32)], (p) => _module._wasm_crypto_inject_entropy(p, 32));
  return kemKeyPairFromSeed(keyExchange, getRandomBytes(sizes.privateKey));
}

/**
 * Encapsulate to a recipient public key.
 * @param {number} keyExchange
 * @param {Uint8Array} publicKey
 * @param {Uint8Array} [randomness] known-answer tests only: ML-KEM m (32),
 *   then for X25519_MLKEM768 the X25519 ephemeral private key (32). Defaults
 *   to fresh randomness from crypto.getRandomValues.
 * @returns {{sharedSecret: Uint8Array, ephemeralPublicKey: Uint8Array, kemCiphertext: Uint8Array}}
 *   ephemeralPublicKey and kemCiphertext are ENC.EPHEMERAL_PUBLIC_KEY and
 *   ENC.KEM_CIPHERTEXT (ephemeralPublicKey is empty for pure ML-KEM).
 */
export function kemEncapsulate(keyExchange, publicKey, randomness) {
  const sizes = kemSizes(keyExchange);
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== sizes.publicKey) {
    throw new CryptoError(`Public key must be ${sizes.publicKey} bytes`, CryptoErrorCode.INVALID_KEY);
  }
  const coins = randomness ? new Uint8Array(randomness) : getRandomBytes(sizes.randomness);
  if (coins.length !== sizes.randomness) {
    throw new CryptoError(`Randomness must be ${sizes.randomness} bytes`, CryptoErrorCode.INVALID_INPUT);
  }
  const ephSize = keyExchange === KeyExchange.X25519_MLKEM768 ? X25519_PUBLIC_KEY_SIZE : 0;
  const ssPtr = walloc(KEM_SHARED_SECRET_SIZE);
  const ephPtr = walloc(Math.max(ephSize, 1));
  const ctPtr = walloc(sizes.ciphertext);
  try {
    withWasmBytes([publicKey, coins], (pkPtr, rPtr) => {
      if (_module._wasm_crypto_kem_encapsulate(keyExchange, pkPtr, publicKey.length, rPtr, coins.length,
                                               ssPtr, ephPtr, ctPtr) !== 0) {
        throw kemError('KEM encapsulation failed');
      }
    });
    return {
      sharedSecret: wread(ssPtr, KEM_SHARED_SECRET_SIZE),
      ephemeralPublicKey: wread(ephPtr, ephSize),
      kemCiphertext: wread(ctPtr, sizes.ciphertext),
    };
  } finally {
    coins.fill(0);
    wfreeSecure(ssPtr, KEM_SHARED_SECRET_SIZE);
    wfree(ephPtr);
    wfree(ctPtr);
  }
}

/**
 * Decapsulate ENC.EPHEMERAL_PUBLIC_KEY / ENC.KEM_CIPHERTEXT with the private
 * key (seed). A tampered ciphertext yields an unrelated secret (FIPS 203
 * implicit rejection); the AES-256-GCM tag is what detects it.
 */
export function kemDecapsulate(keyExchange, privateKey, ephemeralPublicKey, kemCiphertext) {
  ensureInit();
  const eph = toBytes(ephemeralPublicKey, 'ephemeralPublicKey');
  const ssPtr = walloc(KEM_SHARED_SECRET_SIZE);
  try {
    withWasmBytes([privateKey, eph, kemCiphertext], (skPtr, ephPtr, ctPtr) => {
      if (_module._wasm_crypto_kem_decapsulate(keyExchange, skPtr, privateKey.length, ephPtr, eph.length,
                                               ctPtr, kemCiphertext.length, ssPtr) !== 0) {
        throw kemError('KEM decapsulation failed');
      }
    });
    return wread(ssPtr, KEM_SHARED_SECRET_SIZE);
  } finally {
    wfreeSecure(ssPtr, KEM_SHARED_SECRET_SIZE);
  }
}

/** SHA3-256 (FIPS 202). */
export function sha3_256(data) {
  ensureInit();
  const bytes = toBytes(data, 'data');
  const out = walloc(32);
  try {
    withWasmBytes([bytes], (p) => {
      if (_module._wasm_crypto_sha3_256(p, bytes.length, out) !== 0) throw kemError('SHA3-256 failed');
    });
    return wread(out, 32);
  } finally {
    wfree(out);
  }
}

/** SHAKE256 (FIPS 202) with `length` output bytes. */
export function shake256(data, length) {
  ensureInit();
  const bytes = toBytes(data, 'data');
  const out = walloc(length);
  try {
    withWasmBytes([bytes], (p) => {
      if (_module._wasm_crypto_shake256(p, bytes.length, out, length) !== 0) throw kemError('SHAKE256 failed');
    });
    return wread(out, length);
  } finally {
    wfree(out);
  }
}

/**
 * Derive `length` bytes with an ENC KDF:
 *   KDF.HKDF_SHA256 / KDF.HKDF_SHA384: HKDF (RFC 5869)
 *   KDF.SHAKE256: SHAKE256(BE32(|salt|) || salt || BE32(|ikm|) || ikm || info)
 */
export function deriveKeyWithKDF(kdf, ikm, salt, info, length = KEY_SIZE) {
  ensureInit();
  const s = toBytes(salt, 'salt');
  const i = toBytes(info, 'info');
  const out = walloc(length);
  try {
    withWasmBytes([ikm, s, i], (ikmPtr, saltPtr, infoPtr) => {
      if (_module._wasm_crypto_kdf(kdf, ikmPtr, ikm.length, saltPtr, s.length, infoPtr, i.length, out, length) !== 0) {
        throw new CryptoError(`KDF ${kdf} failed`, CryptoErrorCode.INVALID_INPUT);
      }
    });
    return wread(out, length);
  } finally {
    wfreeSecure(out, length);
  }
}

/**
 * The 32-byte ENC session key: KDF(shared secret, no salt, info = CONTEXT).
 * With KDF.HKDF_SHA256 this is the key forEncryption derives for the
 * classical exchanges.
 */
export function deriveEncSessionKey(kdf, sharedSecret, context) {
  return deriveKeyWithKDF(kdf, sharedSecret, null, toBytes(context, 'context'), KEY_SIZE);
}

/** AES-256-GCM: returns { ciphertext, tag }. */
export function aesGcmEncrypt(key, nonce, plaintext, aad) {
  ensureInit();
  const a = toBytes(aad, 'aad');
  const tagPtr = walloc(AES_GCM_TAG_SIZE);
  try {
    return withWasmBytes([key, nonce, a, plaintext], (kPtr, nPtr, aPtr, dPtr) => {
      if (_module._wasm_crypto_aes_gcm_encrypt(kPtr, nPtr, aPtr, a.length, dPtr, plaintext.length, tagPtr) !== 0) {
        throw new CryptoError('AES-256-GCM encryption failed', CryptoErrorCode.WASM_ERROR);
      }
      return { ciphertext: wread(dPtr, plaintext.length), tag: wread(tagPtr, AES_GCM_TAG_SIZE) };
    });
  } finally {
    wfree(tagPtr);
  }
}

/** AES-256-GCM decrypt; throws when the tag does not verify. */
export function aesGcmDecrypt(key, nonce, ciphertext, tag, aad) {
  ensureInit();
  const a = toBytes(aad, 'aad');
  return withWasmBytes([key, nonce, a, ciphertext, tag], (kPtr, nPtr, aPtr, dPtr, tPtr) => {
    if (_module._wasm_crypto_aes_gcm_decrypt(kPtr, nPtr, aPtr, a.length, dPtr, ciphertext.length, tPtr) !== 0) {
      throw new CryptoError('AES-256-GCM authentication failed', CryptoErrorCode.AUTHENTICATION_FAILED);
    }
    return wread(dPtr, ciphertext.length);
  });
}

/**
 * The [offset, length] of every encrypted field instance of `buffer` (the
 * bytes format 3 and AES-256-GCM field encryption encrypt), in buffer order.
 * @param {Uint8Array} buffer FlatBuffer without a size prefix
 * @param {Uint8Array} schema binary schema (.bfbs, --bfbs-builtins)
 */
export function encryptedFieldSpans(buffer, schema) {
  ensureInit();
  return withWasmBytes([buffer, schema], (bPtr, sPtr) => {
    const count = _module._wasm_crypto_encrypted_spans(bPtr, buffer.length, sPtr, schema.length, 0, 0);
    if (count < 0) throw kemError('the buffer does not match the schema');
    const out = walloc(Math.max(count * 8, 1));
    try {
      _module._wasm_crypto_encrypted_spans(bPtr, buffer.length, sPtr, schema.length, out, count);
      const v = new Uint32Array(wread(out, count * 8).buffer);
      const spans = [];
      for (let i = 0; i < count; i++) spans.push([v[2 * i], v[2 * i + 1]]);
      return spans;
    } finally {
      wfree(out);
    }
  });
}

// =============================================================================
// Header Utilities
// =============================================================================

export function computeKeyId(publicKey) {
  return sha256(publicKey).slice(0, 8);
}

export function createEncryptionHeader(opts) {
  return {
    version: 2,
    algorithm: opts.algorithm || 'x25519',
    senderPublicKey: opts.senderPublicKey ? new Uint8Array(opts.senderPublicKey) : null,
    recipientKeyId: opts.recipientKeyId ? new Uint8Array(opts.recipientKeyId) : null,
    nonceStart: opts.nonceStart ? new Uint8Array(opts.nonceStart) : generateNonceStart(),
    context: opts.context || null,
  };
}

export function encryptionHeaderToJSON(header) {
  return JSON.stringify({
    version: header.version,
    algorithm: header.algorithm,
    senderPublicKey: bytesToHex(header.senderPublicKey),
    recipientKeyId: bytesToHex(header.recipientKeyId),
    nonceStart: bytesToHex(header.nonceStart),
    context: header.context,
  });
}

export function encryptionHeaderFromJSON(json) {
  const obj = typeof json === 'string' ? JSON.parse(json) : json;
  return {
    version: obj.version,
    algorithm: obj.algorithm,
    senderPublicKey: hexToBytes(obj.senderPublicKey),
    recipientKeyId: hexToBytes(obj.recipientKeyId),
    nonceStart: hexToBytes(obj.nonceStart),
    context: obj.context || null,
  };
}

// =============================================================================
// Schema Parsing (stub)
// =============================================================================

export function parseSchemaForEncryption(schema, rootType) {
  return { rootType, fields: [], enums: {} };
}

// =============================================================================
// Buffer Encryption (stubs - require compiled FlatBuffer schema)
// =============================================================================

export function encryptBuffer() {
  throw new CryptoError('Buffer encryption requires a compiled schema');
}

export function decryptBuffer() {
  throw new CryptoError('Buffer decryption requires a compiled schema');
}

// =============================================================================
// EncryptionContext
// =============================================================================

function _createWasmCtx(key) {
  const keyPtr = walloc(KEY_SIZE);
  try {
    wwrite(keyPtr, key);
    return _module._wasm_crypto_encryption_create(keyPtr, KEY_SIZE);
  } finally {
    wfreeSecure(keyPtr, KEY_SIZE);
  }
}

export class EncryptionContext {
  constructor(key, nonceStart) {
    // Accept hex string
    if (typeof key === 'string') {
      if (!/^[0-9a-fA-F]+$/.test(key)) {
        throw new CryptoError('Invalid hex string for key', CryptoErrorCode.INVALID_KEY);
      }
      if (key.length !== 64) {
        throw new CryptoError(`Hex key must be 64 characters, got ${key.length}`, CryptoErrorCode.INVALID_KEY);
      }
      key = hexToBytes(key);
    }

    if (!(key instanceof Uint8Array) || key.length !== KEY_SIZE) {
      throw new CryptoError(`Key must be Uint8Array, expected ${KEY_SIZE} bytes, got ${key?.length || 0}`, CryptoErrorCode.INVALID_KEY);
    }

    this._key = new Uint8Array(key);
    this._nonceStart = nonceStart ? new Uint8Array(nonceStart) : null;
    this._wasmCtx = null;
    this._wasmModule = null;
    this._algorithm = null;
    this._context = null;
    this._ephemeralPublicKey = null;
    this._recipientKeyId = null;
    this._recordIndex = 0;
    // The format getHeader() declares (EncryptionHeader.version).
    this._version = FIELD_ENCRYPTION_V2;

    if (_module) {
      this._wasmCtx = _createWasmCtx(this._key);
      this._wasmModule = _module;
    }
  }

  static fromHex(hexKey) {
    return new EncryptionContext(hexKey);
  }

  /**
   * @param {Uint8Array} recipientPublicKey
   * @param {{ algorithm?: 'x25519'|'secp256k1', context?: string, nonceStart?: Uint8Array, version?: 2|3 }} [options]
   *   version: the format the header declares; 3 for buffers encrypted with
   *   encryptFieldAt / the format-3 buffer cipher, 2 (the default) for the
   *   per-field encryptScalar(fieldId, recordIndex) format.
   */
  static forEncryption(recipientPublicKey, options = {}) {
    const algorithm = options.algorithm || 'x25519';
    const context = options.context || null;
    const nonceStart = options.nonceStart || generateNonceStart();
    const version = checkFormatVersion(options.version ?? FIELD_ENCRYPTION_V2);

    let ephKP, sharedSecret;

    switch (algorithm) {
      case 'x25519':
        ephKP = x25519GenerateKeyPair();
        sharedSecret = x25519SharedSecret(ephKP.privateKey, recipientPublicKey);
        break;
      case 'secp256k1':
        ephKP = secp256k1GenerateKeyPair();
        sharedSecret = secp256k1SharedSecret(ephKP.privateKey, recipientPublicKey);
        break;
      default:
        throw new CryptoError(`Unsupported algorithm: ${algorithm}. Use x25519 or secp256k1.`, CryptoErrorCode.INVALID_INPUT);
    }

    const info = context ? new TextEncoder().encode(context) : null;
    const symmetricKey = hkdf(sharedSecret, null, info, KEY_SIZE);

    const ctx = new EncryptionContext(symmetricKey, nonceStart);
    ctx._algorithm = algorithm;
    ctx._context = context;
    ctx._ephemeralPublicKey = new Uint8Array(ephKP.publicKey);
    ctx._recipientKeyId = computeKeyId(recipientPublicKey);
    ctx._version = version;
    return ctx;
  }

  static forDecryption(recipientPrivateKey, header, context) {
    const algorithm = header.algorithm || 'x25519';
    const senderPublicKey = header.senderPublicKey;
    const nonceStart = header.nonceStart;
    const ctx_str = context || header.context || null;

    let sharedSecret;
    switch (algorithm) {
      case 'x25519':
        sharedSecret = x25519SharedSecret(recipientPrivateKey, senderPublicKey);
        break;
      case 'secp256k1':
        sharedSecret = secp256k1SharedSecret(recipientPrivateKey, senderPublicKey);
        break;
      default:
        throw new CryptoError(`Unsupported algorithm: ${algorithm}`, CryptoErrorCode.INVALID_INPUT);
    }

    const info = ctx_str ? new TextEncoder().encode(ctx_str) : null;
    const symmetricKey = hkdf(sharedSecret, null, info, KEY_SIZE);

    const enc = new EncryptionContext(symmetricKey, nonceStart);
    enc._algorithm = algorithm;
    enc._context = ctx_str;
    // Headers before format 3 carry version 2 (or none).
    enc._version = checkFormatVersion(header.version ?? FIELD_ENCRYPTION_V2);
    return enc;
  }

  isValid() {
    return this._key !== null && this._key.length === KEY_SIZE;
  }

  getKey() { return new Uint8Array(this._key); }
  getNonceStart() { return this._nonceStart ? new Uint8Array(this._nonceStart) : null; }
  getRecordIndex() { return this._recordIndex; }
  setRecordIndex(n) { this._recordIndex = n; }
  nextRecordIndex() { return ++this._recordIndex; }
  getEphemeralPublicKey() { return this._ephemeralPublicKey ? new Uint8Array(this._ephemeralPublicKey) : null; }
  getAlgorithm() { return this._algorithm; }
  getContext() { return this._context; }
  /** The format this context's header declares (EncryptionHeader.version). */
  getVersion() { return this._version; }

  /**
   * Format-3 buffer key of one record:
   * HKDF-SHA256(key, no salt, "flatbuffers-buffer-v3" || BE32(recordIndex)).
   * @param {number} [recordIndex=0]
   * @returns {Uint8Array} 32 bytes
   */
  deriveBufferKey(recordIndex = 0) {
    ensureInit();
    if (!Number.isInteger(recordIndex) || recordIndex < 0 || recordIndex > 0xFFFFFFFF) {
      throw new CryptoError('recordIndex must be a 32-bit unsigned integer', CryptoErrorCode.INVALID_INPUT);
    }
    const keyPtr = walloc(KEY_SIZE);
    try {
      if (_module._wasm_crypto_derive_buffer_key(this._wasmCtx, recordIndex, keyPtr) !== 0) {
        throw new CryptoError('Buffer key derivation failed', CryptoErrorCode.WASM_ERROR);
      }
      return wread(keyPtr, KEY_SIZE);
    } finally {
      wfreeSecure(keyPtr, KEY_SIZE);
    }
  }

  /**
   * Format 3: encrypt the `length` bytes of one encrypted instance at
   * `offset` in `buffer` (the FlatBuffer, without a size prefix) in place,
   * with deriveBufferKey(recordIndex) and fieldInstanceIV(offset).
   * @param {Uint8Array} buffer
   * @param {number} offset
   * @param {number} length
   * @param {number} [recordIndex=0]
   */
  encryptFieldAt(buffer, offset, length, recordIndex = 0) {
    this._cryptFieldAt(buffer, offset, length, recordIndex, encryptBytes);
  }

  /** Format 3: decrypt one instance in place. */
  decryptFieldAt(buffer, offset, length, recordIndex = 0) {
    this._cryptFieldAt(buffer, offset, length, recordIndex, decryptBytes);
  }

  _cryptFieldAt(buffer, offset, length, recordIndex, cipher) {
    if (length === 0) return;
    const bytes = buffer.subarray(offset, offset + length);
    if (bytes.length !== length) {
      throw new CryptoError('Field range is outside the buffer', CryptoErrorCode.INVALID_INPUT);
    }
    const key = this.deriveBufferKey(recordIndex);
    try {
      cipher(bytes, key, fieldInstanceIV(offset));
    } finally {
      key.fill(0);
    }
  }

  deriveFieldKey(fieldId, recordIndex = 0) {
    ensureInit();
    const keyPtr = walloc(KEY_SIZE);
    try {
      _module._wasm_crypto_derive_field_key(this._wasmCtx, fieldId, keyPtr, recordIndex);
      return wread(keyPtr, KEY_SIZE);
    } finally {
      wfreeSecure(keyPtr, KEY_SIZE);
    }
  }

  deriveFieldNonce(fieldId, recordIndex = 0) {
    if (!this._nonceStart) {
      throw new CryptoError('No nonceStart set');
    }
    const nonce = new Uint8Array(this._nonceStart);
    // XOR fieldId into high bytes for field-level separation
    nonce[0] ^= (fieldId >> 8) & 0xFF;
    nonce[1] ^= fieldId & 0xFF;
    if (recordIndex !== 0) {
      return deriveNonce(nonce, recordIndex);
    }
    return nonce;
  }

  encryptScalar(buffer, offset, length, fieldId, recordIndex = 0) {
    ensureInit();
    if (length === 0) return;

    const keyPtr = walloc(KEY_SIZE);
    const ivPtr = walloc(IV_SIZE);
    const dataPtr = walloc(length);
    try {
      _module._wasm_crypto_derive_field_key(this._wasmCtx, fieldId, keyPtr, recordIndex);
      _module._wasm_crypto_derive_field_iv(this._wasmCtx, fieldId, ivPtr, recordIndex);
      wwrite(dataPtr, buffer.subarray(offset, offset + length));
      _module._wasm_crypto_encrypt_bytes(keyPtr, ivPtr, dataPtr, length);
      buffer.set(wread(dataPtr, length), offset);
    } finally {
      wfreeSecure(keyPtr, KEY_SIZE);
      wfree(ivPtr);
      wfree(dataPtr);
    }
  }

  decryptScalar(buffer, offset, length, fieldId, recordIndex = 0) {
    ensureInit();
    if (length === 0) return;

    const keyPtr = walloc(KEY_SIZE);
    const ivPtr = walloc(IV_SIZE);
    const dataPtr = walloc(length);
    try {
      _module._wasm_crypto_derive_field_key(this._wasmCtx, fieldId, keyPtr, recordIndex);
      _module._wasm_crypto_derive_field_iv(this._wasmCtx, fieldId, ivPtr, recordIndex);
      wwrite(dataPtr, buffer.subarray(offset, offset + length));
      _module._wasm_crypto_decrypt_bytes(keyPtr, ivPtr, dataPtr, length);
      buffer.set(wread(dataPtr, length), offset);
    } finally {
      wfreeSecure(keyPtr, KEY_SIZE);
      wfree(ivPtr);
      wfree(dataPtr);
    }
  }

  /**
   * Session for the SDS ENC 1.0.3 post-quantum exchanges.
   * @param {Uint8Array} recipientPublicKey X25519 || ML-KEM-768 (1216 bytes)
   *   for X25519_MLKEM768, else the ML-KEM public key
   * @param {{keyExchange?: number, kdf?: number, symmetric?: number,
   *   context?: string, nonceStart?: Uint8Array, randomness?: Uint8Array}} [options]
   *   Defaults: KeyExchange.X25519_MLKEM768, KDF.HKDF_SHA384,
   *   SymmetricAlgo.AES_256_GCM. randomness: known-answer tests only.
   */
  static forPostQuantumEncryption(recipientPublicKey, options = {}) {
    const keyExchange = options.keyExchange ?? KeyExchange.X25519_MLKEM768;
    const kdf = options.kdf ?? KDF.HKDF_SHA384;
    const symmetric = options.symmetric ?? SymmetricAlgo.AES_256_GCM;
    const context = options.context || null;
    const enc = kemEncapsulate(keyExchange, recipientPublicKey, options.randomness);
    const key = deriveEncSessionKey(kdf, enc.sharedSecret, context);
    enc.sharedSecret.fill(0);
    const ctx = new EncryptionContext(key, options.nonceStart || generateNonceStart());
    key.fill(0);
    ctx._pq = { keyExchange, kdf, symmetric, ephemeralPublicKey: enc.ephemeralPublicKey, kemCiphertext: enc.kemCiphertext };
    ctx._context = context;
    ctx._recipientKeyId = computeKeyId(recipientPublicKey);
    ctx._version = FIELD_ENCRYPTION_V3;
    return ctx;
  }

  /**
   * Session from a received ENC header (getEncHeader() fields).
   * @param {Uint8Array} recipientPrivateKey the KEM seed
   * @param {{keyExchange: number, kdf: number, symmetric: number,
   *   ephemeralPublicKey: Uint8Array, kemCiphertext: Uint8Array,
   *   nonceStart: Uint8Array, context?: string}} header
   */
  static forPostQuantumDecryption(recipientPrivateKey, header) {
    const ss = kemDecapsulate(header.keyExchange, recipientPrivateKey, header.ephemeralPublicKey, header.kemCiphertext);
    const key = deriveEncSessionKey(header.kdf, ss, header.context || null);
    ss.fill(0);
    const ctx = new EncryptionContext(key, header.nonceStart);
    key.fill(0);
    ctx._pq = {
      keyExchange: header.keyExchange, kdf: header.kdf, symmetric: header.symmetric,
      ephemeralPublicKey: new Uint8Array(header.ephemeralPublicKey || []), kemCiphertext: new Uint8Array(header.kemCiphertext),
    };
    ctx._context = header.context || null;
    ctx._version = FIELD_ENCRYPTION_V3;
    return ctx;
  }

  /**
   * AES-256-GCM field encryption of one record, in place: the (encrypted)
   * fields format 3 encrypts, as one GCM message whose additional data is the
   * whole buffer with those bytes zeroed, then `aad`. Returns the 16-byte tag
   * (ENC.AUTH_TAG).
   */
  encryptBufferAuthenticated(buffer, schema, recordIndex = 0, aad) {
    return this._gcmBuffer(true, buffer, schema, recordIndex, aad, null);
  }

  /** Verify `tag` and decrypt in place; throws (buffer unchanged) on mismatch. */
  decryptBufferAuthenticated(buffer, schema, tag, recordIndex = 0, aad) {
    this._gcmBuffer(false, buffer, schema, recordIndex, aad, tag);
  }

  /** Format-3 AES-256-CTR field encryption of one record, in place. */
  encryptBuffer(buffer, schema, recordIndex = 0) {
    this._ctrBuffer(true, buffer, schema, recordIndex);
  }

  decryptBuffer(buffer, schema, recordIndex = 0) {
    this._ctrBuffer(false, buffer, schema, recordIndex);
  }

  _ctrBuffer(encrypt, buffer, schema, recordIndex) {
    ensureInit();
    const ctx = this._wasmCtx;
    withWasmBytes([buffer, schema], (bPtr, sPtr) => {
      const fn = encrypt ? _module._wasm_crypto_encrypt_buffer_ex : _module._wasm_crypto_decrypt_buffer_ex;
      if (fn(bPtr, buffer.length, sPtr, schema.length, ctx, recordIndex, FIELD_ENCRYPTION_V3) !== 0) {
        throw new CryptoError(_module.UTF8ToString(_module._wasm_crypto_buffer_cipher_error()) || 'buffer cipher failed',
                              CryptoErrorCode.INVALID_INPUT);
      }
      buffer.set(wread(bPtr, buffer.length));
    });
  }

  _gcmBuffer(encrypt, buffer, schema, recordIndex, aad, tag) {
    ensureInit();
    if (!this._nonceStart || this._nonceStart.length !== NONCE_SIZE) {
      throw new CryptoError('AES-256-GCM field encryption needs a 12-byte nonceStart', CryptoErrorCode.INVALID_INPUT);
    }
    const a = toBytes(aad, 'aad');
    const t = encrypt ? new Uint8Array(AES_GCM_TAG_SIZE) : tag;
    if (!(t instanceof Uint8Array) || t.length !== AES_GCM_TAG_SIZE) {
      throw new CryptoError('AUTH_TAG must be 16 bytes', CryptoErrorCode.INVALID_INPUT);
    }
    const ctx = this._wasmCtx;
    return withWasmBytes([buffer, schema, this._nonceStart, a, t], (bPtr, sPtr, nPtr, aPtr, tPtr) => {
      const rc = encrypt
        ? _module._wasm_crypto_encrypt_buffer_gcm(bPtr, buffer.length, sPtr, schema.length, ctx, recordIndex, nPtr, aPtr, a.length, tPtr)
        : _module._wasm_crypto_decrypt_buffer_gcm(bPtr, buffer.length, sPtr, schema.length, ctx, recordIndex, nPtr, aPtr, a.length, tPtr);
      if (rc !== 0) {
        throw new CryptoError(_module.UTF8ToString(_module._wasm_crypto_kem_error()) || 'AES-256-GCM field encryption failed',
                              encrypt ? CryptoErrorCode.WASM_ERROR : CryptoErrorCode.AUTHENTICATION_FAILED);
      }
      buffer.set(wread(bPtr, buffer.length));
      return encrypt ? wread(tPtr, AES_GCM_TAG_SIZE) : undefined;
    });
  }

  /**
   * SDS ENC 1.0.3 header fields of a post-quantum session (names as in the
   * ENC table). authTag: the record's tag from encryptBufferAuthenticated.
   */
  getEncHeader(authTag) {
    if (!this._pq) throw new CryptoError('Not a post-quantum session: use forPostQuantumEncryption()');
    return {
      VERSION: 1,
      KEY_EXCHANGE: this._pq.keyExchange,
      SYMMETRIC: this._pq.symmetric,
      KEY_DERIVATION: this._pq.kdf,
      EPHEMERAL_PUBLIC_KEY: new Uint8Array(this._pq.ephemeralPublicKey),
      NONCE_START: new Uint8Array(this._nonceStart),
      RECIPIENT_KEY_ID: this._recipientKeyId ? new Uint8Array(this._recipientKeyId) : undefined,
      CONTEXT: this._context || undefined,
      KEM_CIPHERTEXT: new Uint8Array(this._pq.kemCiphertext),
      AUTH_TAG: authTag ? new Uint8Array(authTag) : undefined,
    };
  }

  getHeader() {
    if (!this._ephemeralPublicKey) {
      throw new CryptoError('No ephemeral key available. Use forEncryption() for ECIES mode.');
    }
    return {
      version: this._version,
      algorithm: this._algorithm,
      senderPublicKey: new Uint8Array(this._ephemeralPublicKey),
      recipientKeyId: this._recipientKeyId ? new Uint8Array(this._recipientKeyId) : new Uint8Array(8),
      nonceStart: this._nonceStart ? new Uint8Array(this._nonceStart) : generateNonceStart(),
      context: this._context,
    };
  }

  getHeaderJSON() {
    return encryptionHeaderToJSON(this.getHeader());
  }

  /**
   * Zero the key and free the WASM-side context (the module that created it
   * zeroes the key it holds). The context is unusable afterwards.
   */
  destroy() {
    if (this._wasmCtx && this._wasmModule) {
      this._wasmModule._wasm_crypto_encryption_destroy(this._wasmCtx);
    }
    this._wasmCtx = null;
    this._wasmModule = null;
    if (this._key) {
      this._key.fill(0);
      this._key = null;
    }
  }
}
