/**
 * Post-quantum field encryption and post-quantum homomorphic encryption, end
 * to end (DigitalArsenal/spacedatanetwork-stack#1627).
 *
 * Part A: SDS ENC 1.0.3 post-quantum field encryption.
 *   KeyExchange X25519_MLKEM768 (3), MLKEM768 (4), MLKEM1024 (5);
 *   SymmetricAlgo AES_256_CTR (0), AES_256_GCM (1);
 *   KDF HKDF_SHA256 (0), HKDF_SHA384 (1), SHAKE256 (2).
 *   Three independent implementations must agree byte for byte:
 *     - the C++ library, native build (OpenSSL 3.5 ML-KEM), through
 *       tests/pqc_interop_tool.cpp;
 *     - flatc-wasm (the same C++ on Crypto++ + mlkem-native), through
 *       wasm/src/encryption.mjs;
 *     - Go 1.26 (crypto/hpke MLKEM768X25519 / MLKEM768 / MLKEM1024,
 *       crypto/mlkem, crypto/ecdh, crypto/sha3), through wasm/test/go-pqc.
 *   Checked: keys from seeds, derandomized encapsulation, decapsulation, the
 *   X-Wing combiner, the three KDFs, an RFC 9180 HPKE key schedule run in
 *   JavaScript over the flatbuffers shared secret against Go's hpke (both
 *   directions), and AES-256-GCM / AES-256-CTR field encryption of a
 *   FlatBuffer sealed and opened across all three, with tampering refused.
 *   The format-3 HKDF-SHA256 derivation keeps its published vector.
 *
 * Part B: BFV with post-quantum parameters (flatc-wasm + native SEAL 4.1.1).
 *   Every (degree, level) pair uses its exact chain; 3-lane CRT batched
 *   arithmetic over all slots with 0 errors and measured noise budgets:
 *     - n = 16384 kPQ192: S2 depth-1 squared distance on a server context,
 *       then a 40-bit noise flood;
 *     - n = 16384 kPQ128 (384-bit chain): S3 depth-3 polynomial;
 *     - n = 32768 kPQ192: depth-3 polynomial.
 *   Classical / mislabeled / old-format keys and unknown levels are refused
 *   (and the native suite refuses SEAL's real tc128 BFVDefault key). The
 *   Core-SVP (primal uSVP) estimate is recomputed from the reported chains.
 *
 * Finally the existing native suites, tests/he_encryption/
 * he-batching-range.e2e.mjs and `npm test` must still pass.
 *
 * Environment:
 *   FB_NATIVE_BUILD    native CMake build directory (default ../build/native;
 *                      configured with tests, OpenSSL and SEAL if missing)
 *   PQC_E2E_SKIP_NPM_TEST=1  do not run `npm test` at the end
 */

import { execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import createFlatcWasm from "../dist/flatc-wasm.js";
import { FlatcRunner } from "../src/runner.mjs";
import * as enc from "../src/encryption.mjs";
import { HEContext, HESecurityLevel, initHEModule } from "../src/he-context.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmDir = path.resolve(here, "..");
const repo = path.resolve(wasmDir, "..");
const nativeBuild = path.resolve(process.env.FB_NATIVE_BUILD || path.join(repo, "build", "native"));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fb-pqc-e2e-"));

let failures = 0;
let passes = 0;
function check(condition, message) {
  if (condition) {
    passes++;
    console.log(`  ✓ ${message}`);
  } else {
    failures++;
    console.log(`  ✗ ${message}`);
  }
}
function attempt(message, fn) {
  try {
    return fn();
  } catch (e) {
    check(false, `${message} (threw: ${e.message})`);
    return undefined;
  }
}
function throws(fn) {
  try {
    fn();
    return "";
  } catch (e) {
    return e.message || String(e);
  }
}
const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const nh = (b) => (b && b.length ? hex(b) : "-");
// Deterministic test bytes.
const bytes = (label, n) => {
  const out = new Uint8Array(n);
  for (let i = 0, c = 0; i < n; c++) {
    const block = crypto.createHash("sha256").update(`${label}/${c}`).digest();
    out.set(block.subarray(0, Math.min(32, n - i)), i);
    i += 32;
  }
  return out;
};
const ALGS = [
  { id: enc.KeyExchange.X25519_MLKEM768, name: "X25519_MLKEM768", seed: 32, pk: 1216, eph: 32, ct: 1088, rand: 64, hpkeKem: 0x647a },
  { id: enc.KeyExchange.MLKEM768, name: "MLKEM768", seed: 64, pk: 1184, eph: 0, ct: 1088, rand: 32, hpkeKem: 0x0041 },
  { id: enc.KeyExchange.MLKEM1024, name: "MLKEM1024", seed: 64, pk: 1568, eph: 0, ct: 1568, rand: 32, hpkeKem: 0x0042 },
];
const KDF_NAMES = ["HKDF_SHA256", "HKDF_SHA384", "SHAKE256"];

// --- Tools -------------------------------------------------------------------
function run(cmd, args, options = {}) {
  return execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 256 << 20, ...options });
}

function ensureNative() {
  const targets = ["flattests_pqc_interop", "flattests_he", "flattests_encryption", "flattests_encryption_fallback"];
  if (!fs.existsSync(path.join(nativeBuild, "CMakeCache.txt"))) {
    console.log(`  configuring ${nativeBuild}`);
    run("cmake", ["-G", "Ninja", "-B", nativeBuild, "-S", repo, "-DCMAKE_BUILD_TYPE=Release",
      "-DFLATBUFFERS_BUILD_TESTS=ON", "-DFLATBUFFERS_USE_OPENSSL=ON", "-DFLATBUFFERS_USE_SEAL=ON"], { stdio: "inherit" });
  }
  run("nice", ["-n", "20", "cmake", "--build", nativeBuild, "--target", ...targets], { stdio: "inherit" });
}
const tool = (...args) => {
  const out = run(path.join(nativeBuild, "flattests_pqc_interop"), args.map(String));
  return Object.fromEntries(out.trim().split("\n").map((l) => {
    const i = l.indexOf("=");
    return [l.slice(0, i), l.slice(i + 1)];
  }));
};
const toolFails = (...args) => spawnSync(path.join(nativeBuild, "flattests_pqc_interop"), args.map(String)).status !== 0;

let goBinary;
function buildGo() {
  goBinary = path.join(tmp, "go-pqc");
  run("go", ["build", "-o", goBinary, "."], { cwd: path.join(here, "go-pqc"), env: { ...process.env, GOFLAGS: "-mod=mod", GOTOOLCHAIN: "local" } });
}
const go = (requests) => JSON.parse(run(goBinary, [], { input: JSON.stringify(requests) }));

// --- RFC 9180 HPKE key schedule (mode_base), node:crypto ----------------------
function hmac(hash, key, data) {
  return new Uint8Array(crypto.createHmac(hash, key).update(data).digest());
}
const cat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
const i2osp = (v, n) => {
  const b = new Uint8Array(n);
  for (let i = n - 1; i >= 0; i--, v >>= 8) b[i] = v & 0xff;
  return b;
};
function hpkeSchedule(kemId, sharedSecret, info) {
  const suite = cat(Buffer.from("HPKE"), i2osp(kemId, 2), i2osp(0x0001, 2), i2osp(0x0002, 2));
  const v1 = Buffer.from("HPKE-v1");
  const extract = (salt, label, ikm) => hmac("sha256", salt, cat(v1, suite, Buffer.from(label), ikm));
  const expand = (prk, label, inf, length) => {
    const labeled = cat(i2osp(length, 2), v1, suite, Buffer.from(label), inf);
    let t = new Uint8Array(0);
    const out = [];
    for (let i = 1, have = 0; have < length; i++) {
      t = hmac("sha256", prk, cat(t, labeled, [i]));
      out.push(t);
      have += t.length;
    }
    return new Uint8Array(Buffer.concat(out).subarray(0, length));
  };
  const empty = new Uint8Array(0);
  const ctx = cat([0], extract(empty, "psk_id_hash", empty), extract(empty, "info_hash", info));
  // secret = LabeledExtract(salt = shared_secret, "secret", ikm = psk = "")
  const secret = extract(sharedSecret, "secret", empty);
  return {
    key: expand(secret, "key", ctx, 32),
    baseNonce: expand(secret, "base_nonce", ctx, 12),
    export: (exporterContext, length) => expand(expand(secret, "exp", ctx, 32), "sec", Buffer.from(exporterContext), length),
  };
}

// --- Core-SVP (primal uSVP, 2016 estimate as in the HE standard) --------------
function coreSvp(n, logq, sigma = 3.19) {
  const ldelta = (b) => Math.log(((Math.PI * b) ** (1 / b)) * b / (2 * Math.PI * Math.E)) / (2 * (b - 1));
  const lnq = logq * Math.LN2;
  const lnnu = Math.log(sigma / Math.sqrt(2 / 3));
  const lsig = Math.log(sigma);
  const margin = (b, m) => {
    const d = n + m + 1;
    return (2 * b - d - 1) * ldelta(b) + (m * lnq + n * lnnu) / d - (lsig + 0.5 * Math.log(b));
  };
  const bestM = (b) => {
    let lo = 1;
    let hi = 4 * n;
    while (hi - lo > 2) {
      const a = lo + Math.floor((hi - lo) / 3);
      const c = hi - Math.floor((hi - lo) / 3);
      if (margin(b, a) < margin(b, c)) lo = a;
      else hi = c;
    }
    let m = lo;
    for (let k = lo; k <= hi; k++) if (margin(b, k) > margin(b, m)) m = k;
    return { m, margin: margin(b, m) };
  };
  let lo = 60;
  let hi = 4000;
  while (lo < hi) {
    const b = (lo + hi) >> 1;
    if (bestM(b).margin >= 0) hi = b;
    else lo = b + 1;
  }
  const { m } = bestM(lo);
  const d = n + m + 1;
  return { beta: lo, coreSvp: 0.265 * lo, quantum: 0.265 * lo + 16.4 + Math.log2(8 * d), classical: 0.292 * lo + 16.4 + Math.log2(8 * d) };
}

// =============================================================================
console.log("\n=== Post-quantum field encryption + quantum HE (#1627) ===");
console.log("\nSetup:");
attempt("native build", () => {
  ensureNative();
  check(true, `native targets built in ${nativeBuild}`);
});
const backend = attempt("native backend", () => tool("backend").backend);
check(backend === "openssl", `native C++ backend: ${backend} (OpenSSL 3.5 ML-KEM; WASM uses Crypto++ + mlkem-native)`);
attempt("Go 1.26 helper", () => {
  const version = run("go", ["env", "GOVERSION"]).trim();
  check(/^go1\.(2[6-9]|[3-9]\d)/.test(version), `Go toolchain ${version} (crypto/hpke needs 1.26)`);
  buildGo();
  check(fs.existsSync(goBinary), "wasm/test/go-pqc builds");
});
await enc.loadEncryptionWasm();
check(enc.hasPostQuantum(), "flatc-wasm reports post-quantum support");
const runner = await FlatcRunner.init();

// =============================================================================
console.log("\nA1. Enum ordinals (SDS ENC 1.0.3):");
check(JSON.stringify(enc.KeyExchange) === JSON.stringify({ X25519: 0, Secp256k1: 1, P256: 2, X25519_MLKEM768: 3, MLKEM768: 4, MLKEM1024: 5 }),
  "KeyExchange { X25519=0, Secp256k1=1, P256=2, X25519_MLKEM768=3, MLKEM768=4, MLKEM1024=5 }");
check(JSON.stringify(enc.SymmetricAlgo) === JSON.stringify({ AES_256_CTR: 0, AES_256_GCM: 1 }), "SymmetricAlgo { AES_256_CTR=0, AES_256_GCM=1 }");
check(JSON.stringify(enc.KDF) === JSON.stringify({ HKDF_SHA256: 0, HKDF_SHA384: 1, SHAKE256: 2 }), "KDF { HKDF_SHA256=0, HKDF_SHA384=1, SHAKE256=2 }");
{
  const fbs = fs.readFileSync(path.join(wasmDir, "schemas", "encryption_header.fbs"), "utf8");
  check(/X25519_MLKEM768 = 3/.test(fbs) && /MLKEM768 = 4/.test(fbs) && /MLKEM1024 = 5/.test(fbs) && /P384 = 6/.test(fbs) &&
    /AES_256_GCM = 1/.test(fbs) && /HKDF_SHA384 = 1/.test(fbs) && /SHAKE256 = 2/.test(fbs) &&
    /kem_ciphertext: \[ubyte\]/.test(fbs) && /auth_tag: \[ubyte\]/.test(fbs),
  "schemas/encryption_header.fbs carries the ENC ordinals and kem_ciphertext / auth_tag");
}

// =============================================================================
console.log("\nA2. KEM keys, encapsulation, decapsulation (native = WASM = Go):");
const keys = {};
for (const alg of ALGS) {
  attempt(alg.name, () => {
    const sizes = enc.kemSizes(alg.id);
    check(sizes.privateKey === alg.seed && sizes.publicKey === alg.pk && sizes.ciphertext === alg.ct && sizes.randomness === alg.rand,
      `${alg.name} sizes: seed ${sizes.privateKey}, public key ${sizes.publicKey}, ciphertext ${sizes.ciphertext}, coins ${sizes.randomness}`);
    const seed = bytes(`seed-${alg.name}`, alg.seed);
    const wasmKey = enc.kemKeyPairFromSeed(alg.id, seed);
    const nativePk = tool("keygen", alg.id, hex(seed)).pk;
    const [g] = go([{ op: "keygen", alg: alg.id, seed: hex(seed) }]);
    check(hex(wasmKey.publicKey) === nativePk && nativePk === g.pk && wasmKey.publicKey.length === alg.pk,
      `${alg.name} public key from seed: native = WASM = Go (hpke and crypto/mlkem+ecdh)`);
    if (alg.id === enc.KeyExchange.X25519_MLKEM768) {
      const expanded = enc.shake256(seed, 96);
      const x = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), expanded.subarray(64)]), format: "der", type: "pkcs8" });
      const xPub = crypto.createPublicKey(x).export({ type: "spki", format: "der" }).subarray(-32);
      check(same(wasmKey.publicKey.subarray(0, 32), xPub) && g.hpke_pk === hex(wasmKey.publicKey.subarray(32)) + hex(xPub),
        "X25519_MLKEM768 wire order X25519 (32 B, from SHAKE256(seed)[64..96]) || ML-KEM-768; Go hpke order is the reverse");
    }
    keys[alg.id] = { seed, pk: wasmKey.publicKey };

    const coins = bytes(`coins-${alg.name}`, alg.rand);
    const w = enc.kemEncapsulate(alg.id, wasmKey.publicKey, coins);
    const n = tool("encap", alg.id, hex(wasmKey.publicKey), hex(coins));
    const [ge] = go([{ op: "encap", alg: alg.id, pk: hex(wasmKey.publicKey), random: hex(coins) }]);
    check(hex(w.sharedSecret) === n.ss && n.ss === ge.ss && hex(w.kemCiphertext) === n.ct && n.ct === ge.ct &&
      hex(w.ephemeralPublicKey) === (n.eph || "") && (n.eph || "") === ge.eph,
    `${alg.name} derandomized encapsulation: shared secret, KEM_CIPHERTEXT (${w.kemCiphertext.length} B), EPHEMERAL_PUBLIC_KEY (${w.ephemeralPublicKey.length} B) identical`);
    check(w.ephemeralPublicKey.length === alg.eph && w.kemCiphertext.length === alg.ct, `${alg.name} ENC field sizes ${alg.eph} / ${alg.ct}`);
    if (alg.id === enc.KeyExchange.X25519_MLKEM768) {
      // The X-Wing combiner written out from its parts (Go's own crypto/mlkem + ecdh output).
      const [m768] = go([{ op: "encap", alg: enc.KeyExchange.MLKEM768, pk: hex(wasmKey.publicKey.subarray(32)), random: hex(coins.subarray(0, 32)) }]);
      const eph = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), coins.subarray(32)]), format: "der", type: "pkcs8" });
      const peer = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), wasmKey.publicKey.subarray(0, 32)]), format: "der", type: "spki" });
      const ssX = crypto.diffieHellman({ privateKey: eph, publicKey: peer });
      const xwing = crypto.createHash("sha3-256").update(cat(unhex(m768.ss), ssX, w.ephemeralPublicKey, wasmKey.publicKey.subarray(0, 32), enc.XWING_LABEL)).digest();
      check(hex(xwing) === hex(w.sharedSecret),
        "shared secret = SHA3-256(ss_MLKEM768 || ss_X25519 || ct_X25519 || pk_X25519 || 5c2e2f2f5e5c) (node:crypto)");
    }

    const nd = tool("decap", alg.id, hex(seed), nh(w.ephemeralPublicKey), hex(w.kemCiphertext)).ss;
    const wd = enc.kemDecapsulate(alg.id, seed, w.ephemeralPublicKey, w.kemCiphertext);
    const [gd] = go([{ op: "decap", alg: alg.id, seed: hex(seed), eph: hex(w.ephemeralPublicKey), ct: hex(w.kemCiphertext), info: hex(Buffer.from("fb-1627")), exporter: "fb-1627 export" }]);
    check(nd === n.ss && hex(wd) === n.ss && gd.ss === n.ss, `${alg.name} decapsulation: native = WASM = Go = encapsulated secret`);
    check(hex(hpkeSchedule(alg.hpkeKem, wd, Buffer.from("fb-1627")).export("fb-1627 export", 32)) === gd.hpke_export,
      `${alg.name}: an RFC 9180 key schedule over the flatbuffers secret = Go crypto/hpke Recipient.Export`);

    // Fresh randomness: WASM encapsulates, native and Go decapsulate.
    const r = enc.kemEncapsulate(alg.id, wasmKey.publicKey);
    const [gr] = go([{ op: "decap", alg: alg.id, seed: hex(seed), eph: hex(r.ephemeralPublicKey), ct: hex(r.kemCiphertext), info: "", exporter: "x" }]);
    check(tool("decap", alg.id, hex(seed), nh(r.ephemeralPublicKey), hex(r.kemCiphertext)).ss === hex(r.sharedSecret) && gr.ss === hex(r.sharedSecret),
      `${alg.name} random encapsulation (WASM CSPRNG) opens in native and Go`);
    // Implicit rejection: a modified ciphertext gives an unrelated secret on every side.
    const bad = new Uint8Array(r.kemCiphertext);
    bad[7] ^= 1;
    const wb = hex(enc.kemDecapsulate(alg.id, seed, r.ephemeralPublicKey, bad));
    const [gb] = go([{ op: "decap", alg: alg.id, seed: hex(seed), eph: hex(r.ephemeralPublicKey), ct: hex(bad), info: "", exporter: "x" }]);
    check(wb !== hex(r.sharedSecret) && wb === tool("decap", alg.id, hex(seed), nh(r.ephemeralPublicKey), hex(bad)).ss && wb === gb.ss,
      `${alg.name} tampered KEM_CIPHERTEXT: implicit rejection secret, identical in native / WASM / Go`);
    check(throws(() => enc.kemEncapsulate(alg.id, wasmKey.publicKey.subarray(1))) !== "" &&
      throws(() => enc.kemDecapsulate(alg.id, seed, r.ephemeralPublicKey, bad.subarray(1))) !== "" &&
      toolFails("decap", alg.id, hex(seed), nh(r.ephemeralPublicKey), hex(bad.subarray(1))),
    `${alg.name} wrong-size public key / ciphertext refused`);
  });
}

// =============================================================================
console.log("\nA3. KDFs (native = WASM = Go = node:crypto) and the HKDF invariant:");
attempt("KDFs", () => {
  const ikm = bytes("kdf-ikm", 32);
  const salt = bytes("kdf-salt", 13);
  const info = Buffer.from("SDS ENC 1.0.3 context");
  const nodeRef = [
    new Uint8Array(crypto.hkdfSync("sha256", ikm, salt, info, 32)),
    new Uint8Array(crypto.hkdfSync("sha384", ikm, salt, info, 32)),
    new Uint8Array(crypto.createHash("shake256", { outputLength: 32 }).update(cat(i2osp(salt.length, 4), salt, i2osp(ikm.length, 4), ikm, info)).digest()),
  ];
  const gk = go([0, 1, 2].map((k) => ({ op: "kdf", kdf: k, seed: hex(ikm), random: hex(salt), info: hex(info) })));
  for (const k of [0, 1, 2]) {
    const w = hex(enc.deriveKeyWithKDF(k, ikm, salt, info, 32));
    const n = tool("kdf", k, hex(ikm), hex(salt), hex(info), 32).okm;
    check(w === n && n === gk[k].okm && n === hex(nodeRef[k]), `${KDF_NAMES[k]}: native = WASM = Go = node:crypto`);
  }
  check(hex(enc.sha3_256(Buffer.from("abc"))) === "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "SHA3-256(\"abc\") FIPS 202 vector");
  // flatbuffers::HKDF (HKDF-SHA256) output unchanged: the format-3 published vector.
  const v3 = enc.hkdf(new Uint8Array(Array.from({ length: 32 }, (_, i) => i)), new Uint8Array(0), cat(Buffer.from("flatbuffers-buffer-v3"), i2osp(0, 4)), 32);
  check(hex(v3) === "c4c46faf2e2a1f24f04b70f54031ca2ce4bdcc70a57898619ae60981c968c32e", "flatbuffers::HKDF (HKDF-SHA256) keeps the format-3 vector byte for byte");
});

// =============================================================================
console.log("\nA4. HPKE (RFC 9180) against Go 1.26 crypto/hpke, both directions:");
for (const alg of ALGS) {
  attempt(`HPKE ${alg.name}`, () => {
    const info = Buffer.from(`hpke-${alg.name}`);
    const plaintext = Buffer.from(`post-quantum FlatBuffer payload for ${alg.name}`);
    const [s] = go([{ op: "hpke_send", alg: alg.id, pk: hex(keys[alg.id].pk), info: hex(info), plaintext: hex(plaintext), exporter: "fb export" }]);
    const ss = enc.kemDecapsulate(alg.id, keys[alg.id].seed, unhex(s.eph), unhex(s.ct));
    const sched = hpkeSchedule(alg.hpkeKem, ss, info);
    const sealed = unhex(s.sealed);
    const d = crypto.createDecipheriv("aes-256-gcm", sched.key, sched.baseNonce);
    d.setAuthTag(sealed.subarray(-16));
    const opened = Buffer.concat([d.update(sealed.subarray(0, -16)), d.final()]);
    check(hex(sched.export("fb export", 32)) === s.hpke_export && opened.equals(plaintext),
      `Go hpke.NewSender(${alg.name}) -> flatbuffers decapsulates its enc; Export matches and Seal opens`);
    const e = enc.kemEncapsulate(alg.id, keys[alg.id].pk);
    const sched2 = hpkeSchedule(alg.hpkeKem, e.sharedSecret, info);
    const c = crypto.createCipheriv("aes-256-gcm", sched2.key, sched2.baseNonce);
    const msg = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
    const [o] = go([{ op: "hpke_open", alg: alg.id, seed: hex(keys[alg.id].seed), eph: hex(e.ephemeralPublicKey), ct: hex(e.kemCiphertext), info: hex(info), sealed: hex(msg) }]);
    check(o.plaintext === hex(plaintext), `flatbuffers encapsulates -> Go hpke.NewRecipient(${alg.name}) opens`);
  });
}

// =============================================================================
console.log("\nA5. ENC field encryption of a FlatBuffer across native / WASM / Go:");
const SCHEMA = {
  entry: "/pq/rec.fbs",
  files: {
    "/pq/rec.fbs": `namespace pq;
table Inner { secret: string (encrypted); n: int; }
table Rec {
  id: string;
  key: [ubyte] (encrypted);
  pos: double (encrypted);
  epoch: long;
  inner: Inner;
  items: [Inner];
  note: string (encrypted);
}
root_type Rec;`,
  },
};
const JSON_IN = JSON.stringify({
  id: "SAT-25544", key: Array.from(bytes("field-key", 24)), pos: 6778.137, epoch: 1764806400,
  inner: { secret: "conjunction screening tasking", n: 7 },
  items: [{ secret: "beam 1", n: 1 }, { secret: "beam 2 ka-band", n: 2 }],
  note: "post-quantum ENC record",
});
const plain = runner.generateBinary(SCHEMA, JSON_IN, { sizePrefix: false });
const bfbs = runner._generateEncryptionSchema(SCHEMA);
const schemaFile = path.join(tmp, "rec.bfbs");
const plainFile = path.join(tmp, "plain.bin");
fs.writeFileSync(schemaFile, bfbs);
fs.writeFileSync(plainFile, plain);
const spans = enc.encryptedFieldSpans(plain, bfbs);
const spanText = spans.map(([o, l]) => `${o}:${l}`).join(",");
check(spans.length === 6 && tool("spans", schemaFile, plainFile).spans === spanText,
  `encrypted spans (key, pos, note, 3 x Inner.secret) found by WASM = native: ${spanText}`);
const inSpan = (k) => spans.some(([o, l]) => k >= o && k < o + l);
const outsideIndex = plain.findIndex((_, k) => !inSpan(k) && k > 8);
const CONTEXT = "pq-e2e";
const ctxHex = hex(Buffer.from(CONTEXT));
const AAD = Buffer.from("record-header-v1");
const RECORD = 5;
const nonceStart = bytes("nonce-start", 12);
nonceStart[11] = 0xfe; // the record add carries across bytes
const plainJson = runner.generateJSON(SCHEMA, { path: "/pq/plain.bin", data: plain });

const COMBOS = [
  { alg: ALGS[0], kdf: enc.KDF.HKDF_SHA384 },
  { alg: ALGS[1], kdf: enc.KDF.HKDF_SHA256 },
  { alg: ALGS[2], kdf: enc.KDF.SHAKE256 },
];
for (const { alg, kdf } of COMBOS) {
  attempt(`${alg.name} + ${KDF_NAMES[kdf]}`, () => {
    const label = `${alg.name} + ${KDF_NAMES[kdf]} + AES_256_GCM`;
    const coins = bytes(`buffer-coins-${alg.name}`, alg.rand);
    // WASM seals (deterministic coins so all three sides can be compared).
    const sender = enc.EncryptionContext.forPostQuantumEncryption(keys[alg.id].pk, { keyExchange: alg.id, kdf, context: CONTEXT, nonceStart, randomness: coins });
    const wbuf = new Uint8Array(plain);
    const tag = sender.encryptBufferAuthenticated(wbuf, bfbs, RECORD, AAD);
    const header = sender.getEncHeader(tag);
    sender.destroy();
    check(header.KEY_EXCHANGE === alg.id && header.SYMMETRIC === 1 && header.KEY_DERIVATION === kdf &&
      header.EPHEMERAL_PUBLIC_KEY.length === alg.eph && header.KEM_CIPHERTEXT.length === alg.ct && header.AUTH_TAG.length === 16,
    `${label}: ENC header KEY_EXCHANGE=${alg.id} SYMMETRIC=1 KDF=${kdf}, EPHEMERAL ${alg.eph} B, KEM_CIPHERTEXT ${alg.ct} B, AUTH_TAG 16 B`);
    check(spans.every(([o, l]) => !same(wbuf.subarray(o, o + l), plain.subarray(o, o + l))) &&
      plain.every((v, k) => inSpan(k) || wbuf[k] === v), `${label}: every encrypted span is ciphertext, every other byte unchanged`);
    // Native seals with the same coins: identical bytes and tag.
    const nOut = path.join(tmp, `native-${alg.id}.bin`);
    const ns = tool("seal", alg.id, kdf, 1, hex(keys[alg.id].pk), hex(coins), schemaFile, plainFile, RECORD, hex(nonceStart), ctxHex, hex(AAD), nOut);
    // Go seals with the same coins.
    const [gs] = go([{ op: "seal_buffer", alg: alg.id, kdf, pk: hex(keys[alg.id].pk), random: hex(coins), buffer: hex(plain), spans,
      record: RECORD, nonce_start: hex(nonceStart), context: ctxHex, aad: hex(AAD) }]);
    check(same(fs.readFileSync(nOut), wbuf) && gs.buffer === hex(wbuf) && ns.tag === hex(tag) && gs.tag === hex(tag) &&
      ns.ct === hex(header.KEM_CIPHERTEXT) && gs.ct === ns.ct && (ns.eph || "") === hex(header.EPHEMERAL_PUBLIC_KEY),
    `${label}: native, WASM and Go seal to identical ciphertext, tag and ENC fields`);
    // Open everywhere.
    const encFile = path.join(tmp, `wasm-${alg.id}.bin`);
    fs.writeFileSync(encFile, wbuf);
    const openOut = path.join(tmp, `open-${alg.id}.bin`);
    tool("open", alg.id, kdf, 1, hex(keys[alg.id].seed), nh(header.EPHEMERAL_PUBLIC_KEY), hex(header.KEM_CIPHERTEXT), hex(tag), schemaFile, encFile, RECORD, hex(nonceStart), ctxHex, hex(AAD), openOut);
    const [go_] = go([{ op: "open_buffer", alg: alg.id, kdf, seed: hex(keys[alg.id].seed), eph: hex(header.EPHEMERAL_PUBLIC_KEY), ct: hex(header.KEM_CIPHERTEXT),
      tag: hex(tag), buffer: hex(wbuf), spans, record: RECORD, nonce_start: hex(nonceStart), context: ctxHex, aad: hex(AAD) }]);
    const decHeader = { keyExchange: alg.id, kdf, symmetric: 1, ephemeralPublicKey: header.EPHEMERAL_PUBLIC_KEY, kemCiphertext: header.KEM_CIPHERTEXT, nonceStart, context: CONTEXT };
    const receiver = enc.EncryptionContext.forPostQuantumDecryption(keys[alg.id].seed, decHeader);
    const wopen = new Uint8Array(wbuf);
    receiver.decryptBufferAuthenticated(wopen, bfbs, tag, RECORD, AAD);
    check(same(fs.readFileSync(openOut), plain) && go_.buffer === hex(plain) && same(wopen, plain) &&
      runner.generateJSON(SCHEMA, { path: "/pq/open.bin", data: wopen }) === plainJson,
    `${label}: native, WASM and Go open it to the original FlatBuffer (JSON identical)`);
    // Go seals with fresh coins; WASM and native open.
    const coins2 = bytes(`buffer-coins-2-${alg.name}`, alg.rand);
    const [g2] = go([{ op: "seal_buffer", alg: alg.id, kdf, pk: hex(keys[alg.id].pk), random: hex(coins2), buffer: hex(plain), spans,
      record: RECORD, nonce_start: hex(nonceStart), context: ctxHex, aad: hex(AAD) }]);
    const r2 = enc.EncryptionContext.forPostQuantumDecryption(keys[alg.id].seed, { ...decHeader, ephemeralPublicKey: unhex(g2.eph), kemCiphertext: unhex(g2.ct) });
    const fromGo = unhex(g2.buffer);
    r2.decryptBufferAuthenticated(fromGo, bfbs, unhex(g2.tag), RECORD, AAD);
    const goFile = path.join(tmp, `go-${alg.id}.bin`);
    fs.writeFileSync(goFile, unhex(g2.buffer));
    tool("open", alg.id, kdf, 1, hex(keys[alg.id].seed), g2.eph || "-", g2.ct, g2.tag, schemaFile, goFile, RECORD, hex(nonceStart), ctxHex, hex(AAD), openOut);
    check(same(fromGo, plain) && same(fs.readFileSync(openOut), plain), `${label}: Go-sealed buffer opens in WASM and native`);
    // Tampering.
    const refuse = (what, mutate, aad = AAD, record = RECORD) => {
      const b = new Uint8Array(wbuf);
      const t = new Uint8Array(tag);
      mutate(b, t);
      const before = new Uint8Array(b);
      const message = throws(() => receiver.decryptBufferAuthenticated(b, bfbs, t, record, aad));
      const f = path.join(tmp, "tampered.bin");
      fs.writeFileSync(f, before);
      const nativeRefused = toolFails("open", alg.id, kdf, 1, hex(keys[alg.id].seed), nh(header.EPHEMERAL_PUBLIC_KEY), hex(header.KEM_CIPHERTEXT), hex(t), schemaFile, f, record, hex(nonceStart), ctxHex, hex(aad), openOut);
      check(message !== "" && same(b, before) && nativeRefused, `${label}: ${what} refused by WASM (buffer untouched) and native`);
    };
    refuse("a flipped ciphertext bit", (b) => { b[spans[2][0]] ^= 0x01; });
    refuse("a flipped plaintext byte outside the spans (AAD)", (b) => { b[outsideIndex] ^= 0x80; });
    refuse("a flipped tag bit", (_, t) => { t[0] ^= 0x01; });
    refuse("other caller AAD", () => {}, Buffer.from("record-header-v2"));
    refuse("another record index (nonce/key)", () => {}, AAD, RECORD + 1);
    receiver.destroy();
    r2.destroy();
  });
}
attempt("AES_256_CTR under a post-quantum session", () => {
  const alg = ALGS[0];
  const coins = bytes("ctr-coins", alg.rand);
  const s = enc.EncryptionContext.forPostQuantumEncryption(keys[alg.id].pk, { kdf: enc.KDF.HKDF_SHA384, symmetric: 0, context: CONTEXT, nonceStart, randomness: coins });
  const b = new Uint8Array(plain);
  s.encryptBuffer(b, bfbs, RECORD);
  const nOut = path.join(tmp, "ctr-native.bin");
  const ns = tool("seal", alg.id, 1, 0, hex(keys[alg.id].pk), hex(coins), schemaFile, plainFile, RECORD, hex(nonceStart), ctxHex, "-", nOut);
  check(same(fs.readFileSync(nOut), b) && ns.ct === hex(s.getEncHeader().KEM_CIPHERTEXT), "X25519_MLKEM768 + HKDF_SHA384 + AES_256_CTR (format 3): native = WASM bytes");
  const r = enc.EncryptionContext.forPostQuantumDecryption(keys[alg.id].seed, { keyExchange: alg.id, kdf: 1, symmetric: 0,
    ephemeralPublicKey: s.getEncHeader().EPHEMERAL_PUBLIC_KEY, kemCiphertext: s.getEncHeader().KEM_CIPHERTEXT, nonceStart, context: CONTEXT });
  r.decryptBuffer(b, bfbs, RECORD);
  check(same(b, plain), "the CTR record opens in WASM");
  s.destroy();
  r.destroy();
});

// =============================================================================
console.log("\nB. Quantum HE (BFV, SEAL 4.1.1, 3-lane CRT batching) in flatc-wasm:");
const HE_CHAINS = {
  "8192/1": [48, 48, 48, 48], "8192/2": [47, 47, 47],
  "16384/1": [48, 48, 48, 48, 48, 48, 48, 48], "16384/2": [56, 57, 57, 57, 57],
  "32768/1": Array(14).fill(59), "32768/2": Array(10).fill(57),
};
const CEILINGS = { "8192/1": 202, "16384/1": 411, "32768/1": 827, "8192/2": 141, "16384/2": 284, "32768/2": 571 };
const budgets = {};
const HE = await createFlatcWasm();
initHEModule(HE);
const LEVEL_NAME = { 1: "kPQ128", 2: "kPQ192" };
const SLOTS_CHECK = (values, expected) => {
  let errors = 0;
  for (let i = 0; i < expected.length; i++) if (values[i] !== expected[i]) errors++;
  return errors;
};

attempt("chains", () => {
  for (const n of [8192, 16384]) {
    for (const level of [1, 2]) {
      const c = HEContext.createClient(n, level);
      const bits = c.getCoeffModulusBits();
      const key = `${n}/${level}`;
      check(c.getSecurityLevel() === level && c.getPolyModulusDegree() === n && JSON.stringify(bits) === JSON.stringify(HE_CHAINS[key]) &&
        c.getCoeffModulusBitCount() <= CEILINGS[key],
      `n=${n} ${LEVEL_NAME[level]}: chain {${bits.join(",")}} = ${c.getCoeffModulusBitCount()} b <= ceiling ${CEILINGS[key]}`);
      c.destroy();
    }
  }
  const d = HEContext.createClient();
  check(d.getPolyModulusDegree() === 16384 && d.getSecurityLevel() === HESecurityLevel.PQ192, "default context: n=16384 kPQ192");
  d.destroy();
});

attempt("S2 + flood", () => {
  const N = 16384;
  const client = HEContext.createClient(N, HESecurityLevel.PQ192);
  const server = HEContext.createServer(client.getPublicKey());
  server.setRelinKeys(client.getRelinKeys());
  check(server.getSecurityLevel() === 2 && !server.canDecrypt(), "server context from the public key: kPQ192, cannot decrypt");
  const dx = new BigInt64Array(N), dy = new BigInt64Array(N), dz = new BigInt64Array(N);
  const expected = new Array(N);
  for (let i = 0; i < N; i++) {
    dx[i] = BigInt(((i * 7919) % 60001) - 30000);
    dy[i] = BigInt(((i * 104729) % 50021) - 25010);
    dz[i] = BigInt(((i * 1299709) % 40009) - 20004);
    expected[i] = dx[i] * dx[i] + dy[i] * dy[i] + dz[i] * dz[i];
  }
  const cx = client.encryptInt64Vector(dx, 20), cy = client.encryptInt64Vector(dy, 20), cz = client.encryptInt64Vector(dz, 20);
  const fresh = client.getNoiseBudget(cx);
  const d2 = server.add(server.add(server.multiply(cx, cx), server.multiply(cy, cy)), server.multiply(cz, cz));
  const before = client.getNoiseBudget(d2);
  const required = client.getFloodRequiredBudget(40);
  const flooded = server.floodNoise(d2, 40);
  const flooded2 = server.floodNoise(d2, 40);
  const after = client.getNoiseBudget(flooded);
  const values = client.decryptInt64Vector(flooded);
  const errors = SLOTS_CHECK(values, expected);
  budgets.s2 = { fresh, depth1: before, required, afterFlood: after, errors };
  check(before >= required, `n=16384 kPQ192 S2 depth-1 (${N} slots): budget ${before} bits >= ${required} needed for a 40-bit flood (fresh ${fresh})`);
  check(after > 0 && after <= 10 && !same(flooded, d2) && !same(flooded, flooded2), `after the 40-bit flood: ${after} bits left (residual 8 + 1), fresh randomness each time`);
  check(errors === 0 && values.length === N, `S2 squared distances over all ${N} slots after flooding: ${errors} errors`);
  const deep = client.multiply(d2, d2);
  const deepBudget = client.getNoiseBudget(deep);
  check(deepBudget < required && /budget|noise/i.test(throws(() => client.floodNoise(deep, 40))),
    `a ciphertext with ${deepBudget} bits (< ${required}) is refused by the client's floodNoise`);
  // Refusals: unknown levels and keys that are not exactly a post-quantum chain.
  check(throws(() => HEContext.createClient(N, 0)) !== "" && throws(() => HEContext.createClient(N, 3)) !== "" &&
    HE._wasm_he_context_create_client_ex(N, 3) < 0 && HE._wasm_he_context_create_client_ex(4096, 2) < 0,
  "no classical (level 0), unknown level or n=4096 context can be created (JS and C ABI)");
  const pk = client.getPublicKey();
  const variant = (offset, value) => { const b = new Uint8Array(pk); b[offset] = value; return b; };
  check(pk[0] === 2 && pk[1] === 2 && pk[2] === 3, "public key blob: format 2, level kPQ192, 3 lanes");
  check(/HE server context/.test(throws(() => HEContext.createServer(variant(1, 1)))), "a kPQ192 key relabeled kPQ128 is refused (chain mismatch)");
  check(/HE server context/.test(throws(() => HEContext.createServer(variant(1, 0)))), "a key labeled classical (level 0) is refused");
  check(/HE server context/.test(throws(() => HEContext.createServer(variant(0, 1)))), "a format-1 (pre-#1627, tc128) key is refused");
  const other = HEContext.createClient(N, HESecurityLevel.PQ128);
  check(throws(() => other.add(cx, cx)) !== "", "a kPQ192 ciphertext is refused by a kPQ128 context");
  other.destroy();
  server.destroy();
  client.destroy();
});

const depthThree = (N, level, key) => {
  const client = HEContext.createClient(N, level);
  const x = new BigInt64Array(N), v = new BigInt64Array(N), a = new BigInt64Array(N);
  const expected = new Array(N);
  for (let i = 0; i < N; i++) {
    x[i] = BigInt((i % 501) - 250);
    v[i] = BigInt(((i * 31) % 81) - 40);
    a[i] = BigInt((i % 7) - 3);
    expected[i] = x[i] * x[i] * x[i] * a[i] + x[i] * v[i];
  }
  const cx = client.encryptInt64Vector(x, 12), cv = client.encryptInt64Vector(v, 12), ca = client.encryptInt64Vector(a, 12);
  const x3 = client.multiply(client.multiply(cx, cx), cx);
  const p = client.add(client.multiply(x3, ca), client.multiply(cx, cv));
  const budget = client.getNoiseBudget(p);
  const errors = SLOTS_CHECK(client.decryptInt64Vector(p), expected);
  const bits = client.getCoeffModulusBitCount();
  budgets[key] = { n: N, level: LEVEL_NAME[level], chainBits: bits, depth3: budget, errors };
  client.destroy();
  return { budget, errors, bits };
};
attempt("S3", () => {
  const r = depthThree(16384, HESecurityLevel.PQ128, "s3");
  check(r.bits === 384 && r.errors === 0 && r.budget >= 30,
    `n=16384 kPQ128 (384 b) S3 depth-3 p = x^3 a + x v over 16384 slots: ${r.errors} errors, ${r.budget} bits left`);
});
attempt("n=32768", () => {
  const r = depthThree(32768, HESecurityLevel.PQ192, "n32768");
  check(r.bits === 570 && r.errors === 0 && r.budget >= 150,
    `n=32768 kPQ192 (570 b) depth-3 over 32768 slots: ${r.errors} errors, ${r.budget} bits left`);
});

console.log("\nB2. Core-SVP (primal uSVP, sigma 3.19, ternary secret) of every chain:");
attempt("Core-SVP", () => {
  for (const [key, chain] of Object.entries(HE_CHAINS)) {
    const [n, level] = key.split("/").map(Number);
    const logq = chain.reduce((s, b) => s + b, 0);
    const e = coreSvp(n, logq);
    const target = level === 1 ? 128 : 192;
    check(e.quantum >= target, `n=${n} log q=${logq} ${LEVEL_NAME[level]}: beta ${e.beta}, Core-SVP 0.265 beta = ${e.coreSvp.toFixed(1)}, quantum cost ${e.quantum.toFixed(1)} >= ${target}`);
  }
  const old = coreSvp(16384, 438);
  check(old.quantum < 128 && old.classical >= 128,
    `SEAL BFVDefault(16384) tc128 (438 b): quantum ${old.quantum.toFixed(1)} < 128 (classical ${old.classical.toFixed(1)}): refused`);
});

console.log("\nB3. Native SEAL (flattests_he): the same chains, tc128 BFVDefault refused:");
attempt("native HE", () => {
  const out = run(path.join(nativeBuild, "flattests_he"), [], { cwd: repo });
  const passed = /Passed: (\d+)\/(\d+)/.exec(out);
  check(passed && passed[1] === passed[2], `flattests_he ${passed ? passed[0] : "no result line"}`);
  const grab = (re) => { const m = re.exec(out); return m ? Number(m[1]) : NaN; };
  budgets.native = {
    s2: grab(/n=16384 kPQ192 depth-1 budget: (\d+)/),
    s2AfterFlood: grab(/after 40-bit flood: (\d+)/),
    s3: grab(/n=16384 kPQ128 \(384 b\) depth-3 budget: (\d+)/),
    n32768pq192: grab(/n=32768 kPQ192 \(570 b\) depth-3 budget: (\d+)/),
    n32768pq128: grab(/n=32768 kPQ128 \(826 b\) depth-3 budget: (\d+)/),
  };
  check(Object.values(budgets.native).every((b) => b > 0), `native budgets: ${JSON.stringify(budgets.native)}`);
});

// =============================================================================
console.log("\nC. Existing suites:");
for (const t of ["flattests_encryption", "flattests_encryption_fallback"]) {
  attempt(t, () => {
    const out = run(path.join(nativeBuild, t), [], { cwd: repo });
    check(/ALL TESTS PASSED/.test(out), `${t}: ${(/Passed: \d+\/\d+/.exec(out) || ["?"])[0]}`);
  });
}
attempt("he-batching-range", () => {
  // The registered batching / range / depth contract on the post-quantum
  // chains (standalone SEAL build, docs/source/homomorphic_encryption.md).
  const r = spawnSync("nice", ["-n", "20", "node", path.join(repo, "tests", "he_encryption", "he-batching-range.e2e.mjs")],
    { encoding: "utf8", maxBuffer: 512 << 20 });
  let summary = {};
  try { summary = JSON.parse(r.stdout); } catch { /* reported below */ }
  check(r.status === 0 && summary.verdict === "PASS",
    `tests/he_encryption/he-batching-range.e2e.mjs: ${summary.verdict || `exit ${r.status}`} (${summary.exactRoundTrips} exact round trips, ` +
    `${summary.refusalsMatched}/${summary.refusals} refusals, depth ${JSON.stringify(summary.noiseBudgetBitsByDepth)})`);
  if (r.status !== 0) console.log((r.stderr || "").slice(-4000), JSON.stringify(summary.failures || []));
});
if (process.env.PQC_E2E_SKIP_NPM_TEST !== "1") {
  const r = spawnSync("npm", ["test"], { cwd: wasmDir, encoding: "utf8", maxBuffer: 256 << 20 });
  const tail = (r.stdout || "").trim().split("\n").slice(-1)[0];
  check(r.status === 0, `npm test (flatc-wasm suites) exit ${r.status}: ${tail}`);
  if (r.status !== 0) console.log((r.stdout || "").slice(-4000), (r.stderr || "").slice(-4000));
}

fs.rmSync(tmp, { recursive: true, force: true });
console.log("\nMeasured noise budgets (bits):");
console.log(JSON.stringify(budgets, null, 2));
console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
