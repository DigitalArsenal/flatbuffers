/**
 * Homomorphic Encryption Context for FlatBuffers WASM
 *
 * Provides a JavaScript wrapper around the WASM HE functions,
 * enabling homomorphic encryption operations on FlatBuffer data.
 *
 * Requires the HE-enabled WASM build (flatc-wasm-he.js).
 *
 * @example
 * ```js
 * import { HEContext, initHEModule } from './he-context.mjs';
 *
 * // Initialize with WASM module
 * initHEModule(wasmModule);
 *
 * // Create client context (has secret key)
 * const client = HEContext.createClient();
 * const publicKey = client.getPublicKey();
 * const relinKeys = client.getRelinKeys();
 *
 * // Create server context (public key only, cannot decrypt)
 * const server = HEContext.createServer(publicKey);
 * server.setRelinKeys(relinKeys);
 *
 * // Client encrypts values
 * const ct1 = client.encryptInt64(42n);
 * const ct2 = client.encryptInt64(10n);
 *
 * // Server performs homomorphic operations
 * const sum = server.add(ct1, ct2);      // Encrypted 52
 * const prod = server.multiply(ct1, ct2); // Encrypted 420
 *
 * // Client decrypts results
 * console.log(client.decryptInt64(sum));  // 52n
 * console.log(client.decryptInt64(prod)); // 420n
 * ```
 */

let wasmModule = null;

/**
 * Initialize the HE module with a WASM instance.
 * Must be called before using HEContext.
 * @param {object} module - The Emscripten WASM module with HE exports
 */
export function initHEModule(module) {
  wasmModule = module;
}

/**
 * Get the current WASM module (for internal use).
 * @returns {object|null}
 */
export function getHEModule() {
  return wasmModule;
}

/**
 * Get the last error message from WASM.
 * @returns {string}
 */
export function getLastError() {
  if (!wasmModule) return 'WASM module not initialized';
  const errPtr = wasmModule._wasm_get_last_error();
  return errPtr ? wasmModule.UTF8ToString(errPtr) : '';
}

/**
 * Post-quantum security levels (C++ flatbuffers::he::HESecurityLevel). Every
 * context uses an explicit coefficient modulus chain inside the
 * HomomorphicEncryption.org / SEAL v4.1.1 hestdparms.h quantum ceilings;
 * SEAL's classical tc128 chains are refused. Chains (bits):
 *   n = 8192:  PQ128 192 (48 x 4)  PQ192 141 (47 x 3)   additions only
 *   n = 16384: PQ128 384 (48 x 8)  PQ192 284 (56 57 57 57 57)
 *   n = 32768: PQ128 826 (59 x 14) PQ192 570 (57 x 10)
 */
export const HESecurityLevel = Object.freeze({ PQ128: 1, PQ192: 2 });

/** Default: n = 16384 slots at HESecurityLevel.PQ192 (284-bit chain). */
export const DEFAULT_POLY_MODULUS_DEGREE = 16384;
export const DEFAULT_SECURITY_LEVEL = HESecurityLevel.PQ192;

/** Statistical security of floodNoise() by default (bits). */
export const DEFAULT_FLOOD_STATISTICAL_BITS = 40;

// The C ABI reads level 0 as "default"; from JavaScript only an explicit
// post-quantum level is accepted, so nothing can ask for a classical context.
function checkSecurityLevel(securityLevel) {
  if (securityLevel !== HESecurityLevel.PQ128 && securityLevel !== HESecurityLevel.PQ192) {
    throw new Error(`Unsupported HE security level ${securityLevel}: use HESecurityLevel.PQ128 or PQ192 (classical parameters are refused)`);
  }
}

/**
 * HEContext provides homomorphic encryption operations.
 *
 * Two modes:
 * - Client mode (created with createClient): Has secret key, can encrypt/decrypt
 * - Server mode (created with createServer): Public key only, can compute but not decrypt
 */
export class HEContext {
  #contextId;
  #hasSecretKey;

  /**
   * @param {number} contextId - WASM context ID
   * @param {boolean} hasSecretKey - Whether this is a client context
   */
  constructor(contextId, hasSecretKey) {
    this.#contextId = contextId;
    this.#hasSecretKey = hasSecretKey;
  }

  /**
   * Get the underlying WASM context ID (for internal/advanced use).
   * @returns {number}
   */
  getContextId() {
    return this.#contextId;
  }

  /**
   * Create a client context with full key pair.
   * Client can encrypt, decrypt, and perform HE operations.
   *
   * @param {number} [polyModulusDegree=16384] - 8192, 16384 or 32768.
   * @param {number} [securityLevel=HESecurityLevel.PQ192] - PQ128 or PQ192.
   * @returns {HEContext}
   */
  static createClient(polyModulusDegree = DEFAULT_POLY_MODULUS_DEGREE, securityLevel = DEFAULT_SECURITY_LEVEL) {
    if (!wasmModule) throw new Error('WASM module not initialized. Call initHEModule first.');
    checkSecurityLevel(securityLevel);

    const ctxId = wasmModule._wasm_he_context_create_client_ex(polyModulusDegree, securityLevel);
    if (ctxId < 0) {
      throw new Error(`Failed to create HE client context: ${getLastError()}`);
    }
    return new HEContext(ctxId, true);
  }

  /**
   * Create a client context from a deterministic seed.
   * The seed drives key generation only (same seed, same keys); encryption
   * always draws fresh randomness.
   *
   * @param {Uint8Array} seed - at least 32 bytes
   * @param {number} [polyModulusDegree=16384] - 8192, 16384 or 32768
   * @param {number} [securityLevel=HESecurityLevel.PQ192] - PQ128 or PQ192
   * @returns {HEContext}
   */
  static createClientFromSeed(seed, polyModulusDegree = DEFAULT_POLY_MODULUS_DEGREE, securityLevel = DEFAULT_SECURITY_LEVEL) {
    if (!wasmModule) throw new Error('WASM module not initialized. Call initHEModule first.');

    if (!(seed instanceof Uint8Array) || seed.length < 32) {
      throw new Error('Seed must be a Uint8Array of at least 32 bytes');
    }

    // Check if seeded creation is available
    checkSecurityLevel(securityLevel);
    if (typeof wasmModule._wasm_he_context_create_client_seeded_ex !== 'function') {
      throw new Error('Seeded HE context creation not available. Requires HE-enabled WASM build with seeded support.');
    }

    const seedPtr = wasmModule._malloc(seed.length);
    try {
      wasmModule.HEAPU8.set(seed, seedPtr);
      const ctxId = wasmModule._wasm_he_context_create_client_seeded_ex(
        polyModulusDegree, securityLevel, seedPtr, seed.length
      );
      if (ctxId < 0) {
        throw new Error(`Failed to create seeded HE client context: ${getLastError()}`);
      }
      return new HEContext(ctxId, true);
    } finally {
      wasmModule._free(seedPtr);
    }
  }

  /**
   * Create a server context from a public key.
   * Server can perform HE operations but cannot decrypt. Throws for a key
   * whose parameters are not exactly the post-quantum chain of its declared
   * level (SEAL's classical tc128 chains and format-1 keys are refused).
   *
   * @param {Uint8Array} publicKey - Serialized public key from a client context
   * @returns {HEContext}
   */
  static createServer(publicKey) {
    if (!wasmModule) throw new Error('WASM module not initialized. Call initHEModule first.');

    const pkPtr = wasmModule._malloc(publicKey.length);
    try {
      wasmModule.HEAPU8.set(publicKey, pkPtr);
      const ctxId = wasmModule._wasm_he_context_create_server(pkPtr, publicKey.length);
      if (ctxId < 0) {
        throw new Error(`Failed to create HE server context: ${getLastError()}`);
      }
      return new HEContext(ctxId, false);
    } finally {
      wasmModule._free(pkPtr);
    }
  }

  /**
   * Destroy the context and free resources.
   */
  destroy() {
    if (!wasmModule || this.#contextId < 0) return;
    wasmModule._wasm_he_context_destroy(this.#contextId);
    this.#contextId = -1;
  }

  /**
   * Check if this is a client context (has secret key).
   * @returns {boolean}
   */
  canDecrypt() {
    return this.#hasSecretKey;
  }

  /**
   * Get the serialized public key.
   * @returns {Uint8Array}
   */
  getPublicKey() {
    return this.#getKeyData(wasmModule._wasm_he_get_public_key);
  }

  /**
   * Get the serialized relinearization keys.
   * These are needed by server contexts for multiplication.
   * @returns {Uint8Array}
   */
  getRelinKeys() {
    return this.#getKeyData(wasmModule._wasm_he_get_relin_keys);
  }

  /**
   * Get the serialized secret key (client only).
   * @throws {Error} if this is a server context
   * @returns {Uint8Array}
   */
  getSecretKey() {
    if (!this.#hasSecretKey) {
      throw new Error('Cannot get secret key from server context');
    }
    return this.#getKeyData(wasmModule._wasm_he_get_secret_key);
  }

  /**
   * Set relinearization keys (for server context).
   * Required before performing multiplication operations.
   * @param {Uint8Array} relinKeys
   */
  setRelinKeys(relinKeys) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const rkPtr = wasmModule._malloc(relinKeys.length);
    try {
      wasmModule.HEAPU8.set(relinKeys, rkPtr);
      const result = wasmModule._wasm_he_set_relin_keys(this.#contextId, rkPtr, relinKeys.length);
      if (result < 0) {
        throw new Error(`Failed to set relin keys: ${getLastError()}`);
      }
    } finally {
      wasmModule._free(rkPtr);
    }
  }

  // =========================================================================
  // Encryption
  // =========================================================================

  /**
   * Encrypt a 64-bit integer.
   * @param {bigint} value
   * @returns {Uint8Array} Serialized ciphertext
   */
  encryptInt64(value) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const outLenPtr = wasmModule._malloc(4);
    try {
      const resultPtr = wasmModule._wasm_he_encrypt_int64(this.#contextId, value, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`Encryption failed: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(outLenPtr);
    }
  }

  /**
   * Encrypt a double (using fixed-point encoding).
   * @param {number} value
   * @returns {Uint8Array} Serialized ciphertext
   */
  encryptDouble(value) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const outLenPtr = wasmModule._malloc(4);
    try {
      const resultPtr = wasmModule._wasm_he_encrypt_double(this.#contextId, value, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`Encryption failed: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(outLenPtr);
    }
  }

  // =========================================================================
  // Decryption (client only)
  // =========================================================================

  /**
   * Decrypt a ciphertext to a 64-bit integer.
   * @param {Uint8Array} ciphertext
   * @returns {bigint}
   * @throws {Error} if this is a server context
   */
  decryptInt64(ciphertext) {
    if (!this.#hasSecretKey) {
      throw new Error('Cannot decrypt: server context has no secret key');
    }
    if (!wasmModule) throw new Error('WASM module not initialized');

    const ctPtr = wasmModule._malloc(ciphertext.length);
    try {
      wasmModule.HEAPU8.set(ciphertext, ctPtr);
      return wasmModule._wasm_he_decrypt_int64(this.#contextId, ctPtr, ciphertext.length);
    } finally {
      wasmModule._free(ctPtr);
    }
  }

  /**
   * Decrypt a ciphertext to a double.
   * @param {Uint8Array} ciphertext
   * @returns {number}
   * @throws {Error} if this is a server context
   */
  decryptDouble(ciphertext) {
    if (!this.#hasSecretKey) {
      throw new Error('Cannot decrypt: server context has no secret key');
    }
    if (!wasmModule) throw new Error('WASM module not initialized');

    const ctPtr = wasmModule._malloc(ciphertext.length);
    try {
      wasmModule.HEAPU8.set(ciphertext, ctPtr);
      return wasmModule._wasm_he_decrypt_double(this.#contextId, ctPtr, ciphertext.length);
    } finally {
      wasmModule._free(ctPtr);
    }
  }

  // =========================================================================
  // Homomorphic operations
  // =========================================================================

  /**
   * Add two ciphertexts homomorphically.
   * @param {Uint8Array} ct1
   * @param {Uint8Array} ct2
   * @returns {Uint8Array}
   */
  add(ct1, ct2) {
    return this.#binaryOp(ct1, ct2, wasmModule._wasm_he_add);
  }

  /**
   * Subtract two ciphertexts homomorphically.
   * @param {Uint8Array} ct1
   * @param {Uint8Array} ct2
   * @returns {Uint8Array}
   */
  sub(ct1, ct2) {
    return this.#binaryOp(ct1, ct2, wasmModule._wasm_he_sub);
  }

  /**
   * Multiply two ciphertexts homomorphically.
   * Requires relinearization keys to be set.
   * @param {Uint8Array} ct1
   * @param {Uint8Array} ct2
   * @returns {Uint8Array}
   */
  multiply(ct1, ct2) {
    return this.#binaryOp(ct1, ct2, wasmModule._wasm_he_multiply);
  }

  /**
   * Negate a ciphertext homomorphically.
   * @param {Uint8Array} ct
   * @returns {Uint8Array}
   */
  negate(ct) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const ctPtr = wasmModule._malloc(ct.length);
    const outLenPtr = wasmModule._malloc(4);
    try {
      wasmModule.HEAPU8.set(ct, ctPtr);
      const resultPtr = wasmModule._wasm_he_negate(this.#contextId, ctPtr, ct.length, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`HE negate failed: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(ctPtr);
      wasmModule._free(outLenPtr);
    }
  }

  /**
   * Add a plaintext value to a ciphertext.
   * @param {Uint8Array} ct
   * @param {bigint} plain
   * @returns {Uint8Array}
   */
  addPlain(ct, plain) {
    return this.#plainOp(ct, plain, wasmModule._wasm_he_add_plain);
  }

  /**
   * Multiply a ciphertext by a plaintext value.
   * @param {Uint8Array} ct
   * @param {bigint} plain
   * @returns {Uint8Array}
   */
  multiplyPlain(ct, plain) {
    return this.#plainOp(ct, plain, wasmModule._wasm_he_multiply_plain);
  }

  // =========================================================================
  // Post-quantum parameters, noise budget, flooding, batched slots
  // =========================================================================

  /** @returns {number} HESecurityLevel.PQ128 or PQ192 */
  getSecurityLevel() {
    return wasmModule._wasm_he_security_level(this.#contextId);
  }

  /** @returns {number} polynomial modulus degree (= slot count) */
  getPolyModulusDegree() {
    return wasmModule._wasm_he_poly_degree(this.#contextId);
  }

  /** @returns {number[]} coefficient modulus prime bit sizes, key-switching prime last */
  getCoeffModulusBits() {
    const count = wasmModule._wasm_he_coeff_modulus_bits(this.#contextId, 0, 0);
    if (count < 0) throw new Error(`HE context error: ${getLastError()}`);
    const out = wasmModule._malloc(Math.max(count * 4, 4));
    try {
      wasmModule._wasm_he_coeff_modulus_bits(this.#contextId, out, count);
      return Array.from(new Int32Array(wasmModule.HEAPU8.buffer, out, count));
    } finally {
      wasmModule._free(out);
    }
  }

  /** @returns {number} log2(q), the sum of getCoeffModulusBits() */
  getCoeffModulusBitCount() {
    return this.getCoeffModulusBits().reduce((a, b) => a + b, 0);
  }

  /**
   * Remaining noise budget (bits) of a ciphertext: the minimum over the
   * plaintext-modulus lanes. Client only; -1 without the secret key or for a
   * ciphertext of another context.
   * @param {Uint8Array} ct
   */
  getNoiseBudget(ct) {
    const ctPtr = wasmModule._malloc(ct.length);
    try {
      wasmModule.HEAPU8.set(ct, ctPtr);
      return wasmModule._wasm_he_noise_budget(this.#contextId, ctPtr, ct.length);
    } finally {
      wasmModule._free(ctPtr);
    }
  }

  /** Budget a ciphertext needs for floodNoise(statisticalBits). */
  getFloodRequiredBudget(statisticalBits = DEFAULT_FLOOD_STATISTICAL_BITS) {
    return wasmModule._wasm_he_flood_required_budget(this.#contextId, statisticalBits);
  }

  /**
   * Noise flooding before a result leaves the server: a fresh encryption of
   * zero plus uniform noise placed 8 bits under the decryption limit, which
   * statistically (2^-statisticalBits) hides any circuit noise of a
   * ciphertext with at least getFloodRequiredBudget() bits left. A client
   * context refuses a ciphertext with less. Values are unchanged.
   * @param {Uint8Array} ct
   * @param {number} [statisticalBits=40]
   * @returns {Uint8Array}
   */
  floodNoise(ct, statisticalBits = DEFAULT_FLOOD_STATISTICAL_BITS) {
    const ctPtr = wasmModule._malloc(ct.length);
    const outLenPtr = wasmModule._malloc(4);
    try {
      wasmModule.HEAPU8.set(ct, ctPtr);
      const resultPtr = wasmModule._wasm_he_flood_noise(this.#contextId, ctPtr, ct.length, statisticalBits, outLenPtr);
      if (resultPtr === 0) throw new Error(`HE floodNoise failed: ${getLastError()}`);
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(ctPtr);
      wasmModule._free(outLenPtr);
    }
  }

  /**
   * Batched encryption: slot i holds values[i] (|v| < 2^boundBits), other
   * slots 0. Every value is split over the three plaintext-modulus lanes
   * (CRT) and recombined on decryption.
   * @param {Array<bigint|number>|BigInt64Array} values
   * @param {number} [boundBits=64]
   * @returns {Uint8Array}
   */
  encryptInt64Vector(values, boundBits = 64) {
    const v = values instanceof BigInt64Array ? values : BigInt64Array.from(values, (x) => BigInt(x));
    const vPtr = wasmModule._malloc(Math.max(v.length * 8, 8));
    const outLenPtr = wasmModule._malloc(4);
    try {
      new BigInt64Array(wasmModule.HEAPU8.buffer, vPtr, v.length).set(v);
      const resultPtr = wasmModule._wasm_he_encrypt_int64_vector(this.#contextId, vPtr, v.length, boundBits, outLenPtr);
      if (resultPtr === 0) throw new Error(`HE vector encryption failed: ${getLastError()}`);
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(vPtr);
      wasmModule._free(outLenPtr);
    }
  }

  /**
   * Decrypt every slot (client only).
   * @param {Uint8Array} ct
   * @returns {BigInt64Array}
   */
  decryptInt64Vector(ct) {
    const slots = this.getPolyModulusDegree();
    const ctPtr = wasmModule._malloc(ct.length);
    const outPtr = wasmModule._malloc(slots * 8);
    try {
      wasmModule.HEAPU8.set(ct, ctPtr);
      const n = wasmModule._wasm_he_decrypt_int64_vector(this.#contextId, ctPtr, ct.length, outPtr, slots);
      if (n < 0) throw new Error(`HE vector decryption failed: ${getLastError()}`);
      return new BigInt64Array(wasmModule.HEAPU8.buffer, outPtr, n).slice();
    } finally {
      wasmModule._free(ctPtr);
      wasmModule._free(outPtr);
    }
  }

  // =========================================================================
  // Private helpers
  // =========================================================================

  #getKeyData(fn) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const outLenPtr = wasmModule._malloc(4);
    try {
      const resultPtr = fn.call(wasmModule, this.#contextId, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`Failed to get key: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(outLenPtr);
    }
  }

  #binaryOp(ct1, ct2, fn) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const ct1Ptr = wasmModule._malloc(ct1.length);
    const ct2Ptr = wasmModule._malloc(ct2.length);
    const outLenPtr = wasmModule._malloc(4);
    try {
      wasmModule.HEAPU8.set(ct1, ct1Ptr);
      wasmModule.HEAPU8.set(ct2, ct2Ptr);
      const resultPtr = fn.call(wasmModule, this.#contextId, ct1Ptr, ct1.length, ct2Ptr, ct2.length, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`HE operation failed: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(ct1Ptr);
      wasmModule._free(ct2Ptr);
      wasmModule._free(outLenPtr);
    }
  }

  #plainOp(ct, plain, fn) {
    if (!wasmModule) throw new Error('WASM module not initialized');

    const ctPtr = wasmModule._malloc(ct.length);
    const outLenPtr = wasmModule._malloc(4);
    try {
      wasmModule.HEAPU8.set(ct, ctPtr);
      const resultPtr = fn.call(wasmModule, this.#contextId, ctPtr, ct.length, plain, outLenPtr);
      if (resultPtr === 0) {
        throw new Error(`HE operation failed: ${getLastError()}`);
      }
      const outLen = wasmModule.getValue(outLenPtr, 'i32');
      return new Uint8Array(wasmModule.HEAPU8.buffer, resultPtr, outLen).slice();
    } finally {
      wasmModule._free(ctPtr);
      wasmModule._free(outLenPtr);
    }
  }
}
