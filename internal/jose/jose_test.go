// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Sign(k, map[string]any{"typ": "x+jwt", "alg": "none"}, map[string]any{"sub": "a"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.Header["alg"] != "ES256" {
		t.Fatalf("alg must be forced to ES256, got %v", p.Header["alg"])
	}
	if err := p.Verify(&k.PublicKey); err != nil {
		t.Fatal(err)
	}
	other, _ := GenerateKey()
	if err := p.Verify(&other.PublicKey); err == nil {
		t.Fatal("verified with the wrong key")
	}
}

func TestVerifyRefusesOtherAlgAndCrit(t *testing.T) {
	k, _ := GenerateKey()
	tok, _ := Sign(k, nil, map[string]any{"a": 1})
	parts := strings.Split(tok, ".")
	for name, hdr := range map[string]string{
		"none":  `{"alg":"none"}`,
		"HS256": `{"alg":"HS256"}`,
		"crit":  `{"alg":"ES256","crit":["exp"]}`,
	} {
		forged := b64.EncodeToString([]byte(hdr)) + "." + parts[1] + "." + parts[2]
		p, err := Parse(forged)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Verify(&k.PublicKey); err == nil {
			t.Fatalf("%s: verified", name)
		}
	}
}

func TestThumbprintMatchesRFC7638Vector(t *testing.T) {
	// RFC 7638 §3.1 uses an RSA key; this checks the EC member order instead
	// against an independently computed value for a fixed key.
	j := JWK{Kty: "EC", Crv: "P-256",
		X: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
	// sha256('{"crv":"P-256","kty":"EC","x":"f83O…","y":"x_FE…"}') base64url
	const want = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U"
	if got := j.Thumbprint(); got != want {
		t.Fatalf("thumbprint %s, want %s", got, want)
	}
}

func TestJWKRoundTripAndCurveCheck(t *testing.T) {
	k, _ := GenerateKey()
	j, err := PublicJWK(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := j.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(&k.PublicKey) {
		t.Fatal("round trip changed the key")
	}
	bad := j
	bad.Y = j.X // not on the curve (overwhelmingly likely)
	if _, err := bad.PublicKey(); err == nil {
		t.Fatal("accepted an off-curve point")
	}
	b, _ := json.Marshal(j)
	if strings.Contains(string(b), `"d"`) {
		t.Fatal("public JWK carries a private member")
	}
}

func TestPrivateKeyPEMRoundTrip(t *testing.T) {
	k, _ := GenerateKey()
	p, err := MarshalPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParsePrivateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if !k2.Equal(k) {
		t.Fatal("pem round trip changed the key")
	}
	if _, err := ParsePrivateKey([]byte("junk")); err == nil {
		t.Fatal("parsed junk")
	}
}

// Red-team finding 5: the header is swapped AND validly re-signed, so only the
// alg/crit checks can refuse it.
func TestVerifyRefusesValidlySignedForgedHeaders(t *testing.T) {
	k, _ := GenerateKey()
	for name, hdr := range map[string]string{
		"none":  `{"alg":"none"}`,
		"HS256": `{"alg":"HS256"}`,
		"ES384": `{"alg":"ES384"}`,
		"crit":  `{"alg":"ES256","crit":["exp"]}`,
	} {
		input := b64.EncodeToString([]byte(hdr)) + "." + b64.EncodeToString([]byte(`{"a":1}`))
		digest := sha256.Sum256([]byte(input))
		r, s, _ := ecdsa.Sign(rand.Reader, k, digest[:])
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		p, err := Parse(input + "." + b64.EncodeToString(sig))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Verify(&k.PublicKey); err == nil {
			t.Fatalf("%s: validly signed forged header accepted", name)
		}
	}
}

func TestPublicJWKRefusesOtherCurves(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := PublicJWK(&k384.PublicKey); err == nil {
		t.Fatal("P-384 key accepted")
	}
	if _, err := (JWK{Kty: "EC", Crv: "P-384", X: "a", Y: "b"}).PublicKey(); err == nil {
		t.Fatal("P-384 JWK accepted")
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k384)
	if _, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("P-384 private key accepted")
	}
}
