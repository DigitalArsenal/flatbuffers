// Copyright 2026 Google Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Go 1.26 reference for wasm/test/test_pqc_and_quantum_he.mjs. It reads a
// JSON array of requests on stdin and writes a JSON array of results.
//
// Two independent Go paths:
//   - crypto/hpke.MLKEM768X25519() (X-Wing), hpke.MLKEM768(), hpke.MLKEM1024():
//     keys from seeds, HPKE senders and recipients (Seal/Open/Export).
//   - crypto/mlkem (+ mlkemtest derandomized encapsulation), crypto/ecdh and
//     crypto/sha3: the X-Wing shared secret written out, which must equal what
//     hpke computes (checked here through Export on every decap).
//
// Byte orders: flatbuffers' X25519_MLKEM768 public key is X25519 || ML-KEM-768
// and its ENC fields carry the X25519 ephemeral key and the ML-KEM ciphertext
// separately; Go's hpke public key is ML-KEM-768 || X25519 and its enc is
// ct_ML-KEM || ct_X25519. Requests use the flatbuffers forms; hpke_* fields use
// Go's.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// ENC KeyExchange ordinals.
const (
	x25519MLKEM768 = 3
	mlkem768       = 4
	mlkem1024      = 5
)

// X-Wing label `\.//^\`.
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

type request struct {
	Op         string   `json:"op"`
	Alg        int      `json:"alg"`
	KDF        int      `json:"kdf"`
	Seed       string   `json:"seed"`
	PK         string   `json:"pk"`
	Random     string   `json:"random"`
	Eph        string   `json:"eph"`
	CT         string   `json:"ct"`
	Tag        string   `json:"tag"`
	Info       string   `json:"info"`
	Plaintext  string   `json:"plaintext"`
	Sealed     string   `json:"sealed"`
	Enc        string   `json:"enc"`
	Buffer     string   `json:"buffer"`
	Spans      [][2]int `json:"spans"`
	Record     uint32   `json:"record"`
	NonceStart string   `json:"nonce_start"`
	Context    string   `json:"context"`
	AAD        string   `json:"aad"`
	Exporter   string   `json:"exporter"`
}

type result map[string]any

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func hpkeKEM(alg int) hpke.KEM {
	switch alg {
	case x25519MLKEM768:
		return hpke.MLKEM768X25519()
	case mlkem768:
		return hpke.MLKEM768()
	case mlkem1024:
		return hpke.MLKEM1024()
	}
	panic(fmt.Sprintf("unknown alg %d", alg))
}

// flatbuffers public key -> Go hpke public key bytes.
func toHPKEPublicKey(alg int, pk []byte) []byte {
	if alg != x25519MLKEM768 {
		return pk
	}
	return append(append([]byte{}, pk[32:]...), pk[:32]...)
}

func fromHPKEPublicKey(alg int, pk []byte) []byte {
	if alg != x25519MLKEM768 {
		return pk
	}
	return append(append([]byte{}, pk[len(pk)-32:]...), pk[:len(pk)-32]...)
}

// ENC fields -> Go hpke enc.
func toHPKEEnc(alg int, eph, ct []byte) []byte {
	if alg != x25519MLKEM768 {
		return ct
	}
	return append(append([]byte{}, ct...), eph...)
}

func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write(xwingLabel)
	return h.Sum(nil)
}

// The X-Wing seed expansion of Go's hpke hybrid KEM, written out.
func expandXWing(seed []byte) (mlkemSeed, x25519Seed []byte) {
	s := sha3.NewSHAKE256()
	s.Write(seed)
	mlkemSeed = make([]byte, 64)
	s.Read(mlkemSeed)
	x25519Seed = make([]byte, 32)
	s.Read(x25519Seed)
	return
}

func keygen(r request) result {
	seed := unhex(r.Seed)
	k, err := hpkeKEM(r.Alg).NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	pkHPKE := k.PublicKey().Bytes()
	// Independent derivation: crypto/mlkem + crypto/ecdh.
	var manual []byte
	switch r.Alg {
	case x25519MLKEM768:
		ms, xs := expandXWing(seed)
		dk, _ := mlkem.NewDecapsulationKey768(ms)
		xk, _ := ecdh.X25519().NewPrivateKey(xs)
		manual = append(xk.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...)
	case mlkem768:
		dk, _ := mlkem.NewDecapsulationKey768(seed)
		manual = dk.EncapsulationKey().Bytes()
	case mlkem1024:
		dk, _ := mlkem.NewDecapsulationKey1024(seed)
		manual = dk.EncapsulationKey().Bytes()
	}
	fb := fromHPKEPublicKey(r.Alg, pkHPKE)
	if !bytes.Equal(fb, manual) {
		panic("hpke and crypto/mlkem+ecdh public keys differ")
	}
	return result{"pk": hx(fb), "hpke_pk": hx(pkHPKE)}
}

// Derandomized encapsulation through crypto/mlkem/mlkemtest + crypto/ecdh.
func encap(r request) result {
	pk := unhex(r.PK)
	random := unhex(r.Random)
	switch r.Alg {
	case mlkem768:
		ek, err := mlkem.NewEncapsulationKey768(pk)
		if err != nil {
			panic(err)
		}
		ss, ct, err := mlkemtest.Encapsulate768(ek, random)
		if err != nil {
			panic(err)
		}
		return result{"ss": hx(ss), "eph": "", "ct": hx(ct)}
	case mlkem1024:
		ek, err := mlkem.NewEncapsulationKey1024(pk)
		if err != nil {
			panic(err)
		}
		ss, ct, err := mlkemtest.Encapsulate1024(ek, random)
		if err != nil {
			panic(err)
		}
		return result{"ss": hx(ss), "eph": "", "ct": hx(ct)}
	case x25519MLKEM768:
		pkX, pkM := pk[:32], pk[32:]
		ek, err := mlkem.NewEncapsulationKey768(pkM)
		if err != nil {
			panic(err)
		}
		ssM, ctM, err := mlkemtest.Encapsulate768(ek, random[:32])
		if err != nil {
			panic(err)
		}
		eph, err := ecdh.X25519().NewPrivateKey(random[32:64])
		if err != nil {
			panic(err)
		}
		peer, err := ecdh.X25519().NewPublicKey(pkX)
		if err != nil {
			panic(err)
		}
		ssX, err := eph.ECDH(peer)
		if err != nil {
			panic(err)
		}
		ctX := eph.PublicKey().Bytes()
		return result{"ss": hx(xwingCombine(ssM, ssX, ctX, pkX)), "eph": hx(ctX), "ct": hx(ctM)}
	}
	panic("unknown alg")
}

// The shared secret written out (crypto/mlkem + crypto/ecdh + crypto/sha3).
func manualDecap(alg int, seed, eph, ct []byte) []byte {
	switch alg {
	case mlkem768:
		dk, _ := mlkem.NewDecapsulationKey768(seed)
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			panic(err)
		}
		return ss
	case mlkem1024:
		dk, _ := mlkem.NewDecapsulationKey1024(seed)
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			panic(err)
		}
		return ss
	case x25519MLKEM768:
		ms, xs := expandXWing(seed)
		dk, _ := mlkem.NewDecapsulationKey768(ms)
		ssM, err := dk.Decapsulate(ct)
		if err != nil {
			panic(err)
		}
		xk, _ := ecdh.X25519().NewPrivateKey(xs)
		peer, err := ecdh.X25519().NewPublicKey(eph)
		if err != nil {
			panic(err)
		}
		ssX, err := xk.ECDH(peer)
		if err != nil {
			panic(err)
		}
		return xwingCombine(ssM, ssX, eph, xk.PublicKey().Bytes())
	}
	panic("unknown alg")
}

func hpkeRecipient(r request, enc []byte) *hpke.Recipient {
	k, err := hpkeKEM(r.Alg).NewPrivateKey(unhex(r.Seed))
	if err != nil {
		panic(err)
	}
	rc, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), unhex(r.Info))
	if err != nil {
		panic(err)
	}
	return rc
}

// Decapsulate the ENC fields both ways; the hpke export proves hpke derived
// its key schedule from the same shared secret the manual path printed.
func decap(r request) result {
	eph, ct := unhex(r.Eph), unhex(r.CT)
	ss := manualDecap(r.Alg, unhex(r.Seed), eph, ct)
	export, err := hpkeRecipient(r, toHPKEEnc(r.Alg, eph, ct)).Export(r.Exporter, 32)
	if err != nil {
		panic(err)
	}
	return result{"ss": hx(ss), "hpke_export": hx(export)}
}

// An HPKE sender to a flatbuffers public key: the flatbuffers side must
// decapsulate enc to the secret hpke used (checked through Export and Open).
func hpkeSend(r request) result {
	pk, err := hpkeKEM(r.Alg).NewPublicKey(toHPKEPublicKey(r.Alg, unhex(r.PK)))
	if err != nil {
		panic(err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), unhex(r.Info))
	if err != nil {
		panic(err)
	}
	export, err := sender.Export(r.Exporter, 32)
	if err != nil {
		panic(err)
	}
	sealed, err := sender.Seal(nil, unhex(r.Plaintext))
	if err != nil {
		panic(err)
	}
	out := result{"enc": hx(enc), "hpke_export": hx(export), "sealed": hx(sealed)}
	if r.Alg == x25519MLKEM768 {
		out["eph"] = hx(enc[len(enc)-32:])
		out["ct"] = hx(enc[:len(enc)-32])
	} else {
		out["eph"] = ""
		out["ct"] = hx(enc)
	}
	return out
}

// Open an HPKE message whose enc flatbuffers produced and whose key schedule
// the test ran in JavaScript from flatbuffers' shared secret.
func hpkeOpen(r request) result {
	rc := hpkeRecipient(r, toHPKEEnc(r.Alg, unhex(r.Eph), unhex(r.CT)))
	plain, err := rc.Open(nil, unhex(r.Sealed))
	if err != nil {
		panic(err)
	}
	return result{"plaintext": hx(plain)}
}

// ENC KDFs (encryption.h DeriveKeyWithKDF).
func deriveKDF(kdf int, ikm, salt, info []byte, length int) []byte {
	switch kdf {
	case 0:
		k, err := hkdf.Key(sha256.New, ikm, salt, string(info), length)
		if err != nil {
			panic(err)
		}
		return k
	case 1:
		k, err := hkdf.Key(sha512.New384, ikm, salt, string(info), length)
		if err != nil {
			panic(err)
		}
		return k
	case 2:
		s := sha3.NewSHAKE256()
		s.Write(binary.BigEndian.AppendUint32(nil, uint32(len(salt))))
		s.Write(salt)
		s.Write(binary.BigEndian.AppendUint32(nil, uint32(len(ikm))))
		s.Write(ikm)
		s.Write(info)
		out := make([]byte, length)
		s.Read(out)
		return out
	}
	panic("unknown kdf")
}

func recordNonce(start []byte, record uint32) []byte {
	n := append([]byte{}, start...)
	idx := uint64(record)
	carry := uint64(0)
	for i := 11; i >= 0; i-- {
		sum := uint64(n[i]) + (idx & 0xff) + carry
		n[i] = byte(sum)
		carry = sum >> 8
		idx >>= 8
	}
	return n
}

func recordKey(session []byte, record uint32) []byte {
	info := append([]byte("flatbuffers-buffer-gcm"), binary.BigEndian.AppendUint32(nil, record)...)
	k, err := hkdf.Key(sha256.New, session, nil, string(info), 32)
	if err != nil {
		panic(err)
	}
	return k
}

func gcmFor(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

// AES-256-GCM field encryption (encryption.h EncryptBufferAuthenticated),
// written out: message = encrypted spans in order, aad = buffer with those
// spans zeroed || aad.
func bufferParts(buffer []byte, spans [][2]int, aad []byte) (msg, ad []byte) {
	ad = append([]byte{}, buffer...)
	for _, s := range spans {
		msg = append(msg, buffer[s[0]:s[0]+s[1]]...)
		for i := s[0]; i < s[0]+s[1]; i++ {
			ad[i] = 0
		}
	}
	return msg, append(ad, aad...)
}

func scatter(buffer []byte, spans [][2]int, msg []byte) []byte {
	out := append([]byte{}, buffer...)
	pos := 0
	for _, s := range spans {
		copy(out[s[0]:s[0]+s[1]], msg[pos:pos+s[1]])
		pos += s[1]
	}
	return out
}

// Decrypt a buffer flatbuffers sealed to a key Go holds.
func openBuffer(r request) result {
	ss := manualDecap(r.Alg, unhex(r.Seed), unhex(r.Eph), unhex(r.CT))
	session := deriveKDF(r.KDF, ss, nil, unhex(r.Context), 32)
	buffer := unhex(r.Buffer)
	msg, ad := bufferParts(buffer, r.Spans, unhex(r.AAD))
	sealed := append(msg, unhex(r.Tag)...)
	plain, err := gcmFor(recordKey(session, r.Record)).Open(nil, recordNonce(unhex(r.NonceStart), r.Record), sealed, ad)
	if err != nil {
		panic(errors.New("Go AES-256-GCM open failed: " + err.Error()))
	}
	return result{"buffer": hx(scatter(buffer, r.Spans, plain)), "ss": hx(ss)}
}

// Seal a plaintext buffer from Go to a flatbuffers public key (derandomized
// encapsulation from r.Random so the test can compare all three sides).
func sealBuffer(r request) result {
	e := encap(r)
	ss := unhex(e["ss"].(string))
	session := deriveKDF(r.KDF, ss, nil, unhex(r.Context), 32)
	buffer := unhex(r.Buffer)
	msg, ad := bufferParts(buffer, r.Spans, unhex(r.AAD))
	sealed := gcmFor(recordKey(session, r.Record)).Seal(nil, recordNonce(unhex(r.NonceStart), r.Record), msg, ad)
	ct, tag := sealed[:len(msg)], sealed[len(msg):]
	return result{"buffer": hx(scatter(buffer, r.Spans, ct)), "tag": hx(tag), "eph": e["eph"], "ct": e["ct"], "ss": e["ss"]}
}

func kdfOp(r request) result {
	return result{"okm": hx(deriveKDF(r.KDF, unhex(r.Seed), unhex(r.Random), unhex(r.Info), 32))}
}

func main() {
	var reqs []request
	if err := json.NewDecoder(os.Stdin).Decode(&reqs); err != nil {
		panic(err)
	}
	out := make([]result, 0, len(reqs))
	for _, r := range reqs {
		switch r.Op {
		case "keygen":
			out = append(out, keygen(r))
		case "encap":
			out = append(out, encap(r))
		case "decap":
			out = append(out, decap(r))
		case "hpke_send":
			out = append(out, hpkeSend(r))
		case "hpke_open":
			out = append(out, hpkeOpen(r))
		case "open_buffer":
			out = append(out, openBuffer(r))
		case "seal_buffer":
			out = append(out, sealBuffer(r))
		case "kdf":
			out = append(out, kdfOp(r))
		default:
			panic("unknown op " + r.Op)
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
