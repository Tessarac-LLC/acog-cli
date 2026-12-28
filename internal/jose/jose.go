// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Package jose implements the small part of JOSE the helper needs: ES256 (P-256)
// keys as JWKs, RFC 7638 thumbprints, and compact JWS signing and verification.
//
// It is deliberately narrow. Only ES256 is produced or accepted; verification
// refuses every other "alg" and any "crit" header, so the helper and its test
// servers cannot be talked into a weaker algorithm.
package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

var b64 = base64.RawURLEncoding

// JWK is a public P-256 key in JWK form (RFC 7517/7518). Only the members a
// thumbprint uses are carried, so a JWK never leaks private material.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// PublicJWK returns the JWK of an ECDSA P-256 public key.
func PublicJWK(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return JWK{}, errors.New("jose: key is not P-256")
	}
	raw, err := pub.Bytes() // uncompressed point 0x04 || X || Y
	if err != nil {
		return JWK{}, fmt.Errorf("jose: encode public key: %w", err)
	}
	return JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(raw[1:33]), Y: b64.EncodeToString(raw[33:65])}, nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url without padding.
// Member order is the RFC's lexicographic order: crv, kty, x, y.
func (j JWK) Thumbprint() string {
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j.Crv, j.Kty, j.X, j.Y)
	sum := sha256.Sum256([]byte(canon))
	return b64.EncodeToString(sum[:])
}

// PublicKey parses the JWK back into an ECDSA public key, checking the point is
// on the curve.
func (j JWK) PublicKey() (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, errors.New("jose: only EC P-256 keys are accepted")
	}
	x, err := b64.DecodeString(j.X)
	if err != nil || len(x) != 32 {
		return nil, errors.New("jose: bad x coordinate")
	}
	y, err := b64.DecodeString(j.Y)
	if err != nil || len(y) != 32 {
		return nil, errors.New("jose: bad y coordinate")
	}
	raw := append([]byte{4}, append(x, y...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("jose: point not on curve: %w", err)
	}
	return pub, nil
}

// GenerateKey creates a fresh P-256 private key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalPrivateKey encodes a private key as PKCS#8 PEM.
func MarshalPrivateKey(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKey decodes a PKCS#8 PEM P-256 private key.
func ParsePrivateKey(p []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(p)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("jose: not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("jose: private key is not P-256")
	}
	return ek, nil
}

// Sign produces a compact ES256 JWS. header must not set "alg"; it is forced.
func Sign(k *ecdsa.PrivateKey, header map[string]any, claims any) (string, error) {
	h := map[string]any{}
	for kk, v := range header {
		h[kk] = v
	}
	h["alg"] = "ES256"
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig), nil
}

// Parsed is a compact JWS split into its decoded parts. Nothing is trusted
// until Verify has succeeded.
type Parsed struct {
	Header       map[string]any
	Claims       map[string]any
	signingInput string
	sig          []byte
}

// Parse splits and decodes a compact JWS without verifying it.
func Parse(token string) (*Parsed, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("jose: not a compact JWS")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("jose: bad header encoding")
	}
	cb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("jose: bad payload encoding")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("jose: bad signature encoding")
	}
	p := &Parsed{signingInput: parts[0] + "." + parts[1], sig: sig}
	if err := json.Unmarshal(hb, &p.Header); err != nil {
		return nil, errors.New("jose: header is not JSON")
	}
	if err := json.Unmarshal(cb, &p.Claims); err != nil {
		return nil, errors.New("jose: payload is not a JSON object")
	}
	return p, nil
}

// Verify checks an ES256 signature against pub. Any alg other than ES256 and
// any "crit" header are refused.
func (p *Parsed) Verify(pub *ecdsa.PublicKey) error {
	if alg, _ := p.Header["alg"].(string); alg != "ES256" {
		return fmt.Errorf("jose: alg %q refused", p.Header["alg"])
	}
	if _, ok := p.Header["crit"]; ok {
		return errors.New("jose: crit header refused")
	}
	if len(p.sig) != 64 {
		return errors.New("jose: bad ES256 signature length")
	}
	digest := sha256.Sum256([]byte(p.signingInput))
	r := new(big.Int).SetBytes(p.sig[:32])
	s := new(big.Int).SetBytes(p.sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("jose: signature does not verify")
	}
	return nil
}

// HeaderJWK returns the "jwk" header member (DPoP proofs carry their key).
func (p *Parsed) HeaderJWK() (JWK, error) {
	raw, ok := p.Header["jwk"]
	if !ok {
		return JWK{}, errors.New("jose: no jwk header")
	}
	b, _ := json.Marshal(raw)
	var j JWK
	if err := json.Unmarshal(b, &j); err != nil {
		return JWK{}, err
	}
	return j, nil
}

// RandomID returns n random bytes base64url-encoded (for jti, state, verifier).
func RandomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("jose: crypto/rand failed: " + err.Error())
	}
	return b64.EncodeToString(b)
}

// B64 exposes the encoding used throughout (base64url, no padding).
func B64() *base64.Encoding { return b64 }
