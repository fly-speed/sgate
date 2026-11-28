// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	cryptoelliptic "crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"

	"github.com/pion/dtls/v3/pkg/crypto/elliptic"
	"github.com/pion/dtls/v3/pkg/crypto/hash"
	"github.com/pion/dtls/v3/pkg/crypto/signature"
	"github.com/pion/dtls/v3/pkg/crypto/signaturehash"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RSA-PSS certificate with id-RSASSA-PSS OID (1.2.840.113549.1.1.10)
// Generated with:
//
//	openssl genpkey -algorithm RSA-PSS -out rsa_pss_key.pem -pkeyopt rsa_keygen_bits:2048
//	openssl req -new -x509 -key rsa_pss_key.pem -out rsa_pss_cert.pem -days 365 -subj "/CN=RSA-PSS-Test"
//
// Note: Go's x509.CreateCertificate does not support creating RSA-PSS certificates,
// and x509.ParsePKCS8PrivateKey cannot parse RSA-PSS private keys (fails with
// "PKCS#8 wrapping contained private key with unknown algorithm: 1.2.840.113549.1.1.10").
// Therefore we use this cert for OID validation testing only.
//
// nolint: gosec
const rsaPSSCertificate = `
-----BEGIN CERTIFICATE-----
MIIDdTCCAimgAwIBAgIUOvVXWgzlj9KVp4TQe+ZATB3PkvswQQYJKoZIhvcNAQEK
MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF
AKIDAgEgMBcxFTATBgNVBAMMDFJTQS1QU1MtVGVzdDAeFw0yNjAxMjQwNDE1MzFa
Fw0yNzAxMjQwNDE1MzFaMBcxFTATBgNVBAMMDFJTQS1QU1MtVGVzdDCCASAwCwYJ
KoZIhvcNAQEKA4IBDwAwggEKAoIBAQCpwVkHm2eU336pNtW7VYuu7nWUkSZxr9Oz
DAQrZbLsdcSeWj/sSe37/EPmtQrH8f8mK7OR7mY1DrodHyAqyGeeHIwTaAMdrrMX
X0RiPbid7w6MU3QZ1q5Hp8IAf8sLrQofchFRLDw6XkMcI4hbWtVJ9GwZiOO2gpDk
uS7SBLEiEzKHme+UzPMFUa2xCypYd/bpO0F+h9vtPDFTCRfK6EFf7mb/QAl1UwfO
Xq5+hMMiKWyhK2OIKhYc98k7eV7nlC4rz5tMY2v1tUJA6/fAZEmAREVE740hxmkN
qN5Enm5tF/ipROPbmQnyCkwtZxKTLi0tz8RTq7lZXRoQr9fo/6ufAgMBAAGjUzBR
MB0GA1UdDgQWBBRpdc2ssJhWnWTm4DPJLW3aDy71WTAfBgNVHSMEGDAWgBRpdc2s
sJhWnWTm4DPJLW3aDy71WTAPBgNVHRMBAf8EBTADAQH/MEEGCSqGSIb3DQEBCjA0
oA8wDQYJYIZIAWUDBAIBBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCi
AwIBIAOCAQEATkolVgnlASfTEvMElGmrLTRVPBovk7ZCpER+/H316xswuUDWKn9t
BUhSCYinj5yywgwgx4sErnB5YkB+SR2kkE8WMAU0SNTh2kLUr4TrdqM1o0S5hGQT
awGCPIWZjip3V0TeAqC4sWTgdy2EBYPEJ0AZGm50/yJlWiOzsdDbzceKjremCxLF
Qgkrd/H9mRfIsybvQZ0SbhCWTbNiGpv+O3q4rJ8l3FiaNc9xt+9/FbzeRIipmVb3
ACeCkdjZt/3rjb/tZRHcURgXYi2109wQOaIE5tAQYFCvaKp3HNdWGU1K5+AO0SIY
k2mwB2RsEXa29/Xzj1eMyG33CDgo55AtDw==
-----END CERTIFICATE-----
`

func TestGenerateKeySignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	clientRandom := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	}
	serverRandom := []byte{
		0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
	}
	publicKey := []byte{
		0x20, 0x9f, 0xd7, 0xad, 0x6d, 0xcf, 0xf4, 0x29, 0x8d, 0xd3, 0xf9, 0x6d, 0x5b, 0x1b, 0x2a, 0xf9, 0x10,
		0xa0, 0x53, 0x5b, 0x14, 0x88, 0xd7, 0xf8, 0xfa, 0xbb, 0x34, 0x9a, 0x98, 0x28, 0x80, 0xb6, 0x15,
	}
	signature, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA)
	assert.NoError(t, err)
	message := append(append([]byte{}, clientRandom...), serverRandom...)
	// TLS named_curve, X25519 (29), followed by a length-prefixed public key.
	message = append(message, 3, 0, 29, byte(len(publicKey)))
	digest := sha256.Sum256(append(message, publicKey...))
	require.NoError(t, rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature))
}

func TestRSAPSSSignatureGeneration(t *testing.T) {
	clientRandom := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	serverRandom := []byte{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	publicKey := []byte{0x10, 0x11, 0x12, 0x13}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Generate PSS signature
	sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
	assert.NoError(t, err)
	assert.NotNil(t, sig)

	// Verify that PSS signature is different from PKCS#1 v1.5 (PSS is randomized)
	sig2, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
	assert.NoError(t, err)
	// PSS signatures should be different each time due to random salt
	assert.NotEqual(t, sig, sig2)
}

func TestRSAPSSSignatureVerification(t *testing.T) {
	clientRandom := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	serverRandom := []byte{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	publicKey := []byte{0x10, 0x11, 0x12, 0x13}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Generate certificate with the public key
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		PublicKey:    &key.PublicKey,
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	assert.NoError(t, err)

	// Generate PSS signature
	sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
	assert.NoError(t, err)

	// Verify PSS signature
	expectedMsg := valueKeyMessage(clientRandom, serverRandom, publicKey, elliptic.X25519)
	err = verifyKeySignature(expectedMsg, sig, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, [][]byte{rawCert})
	assert.NoError(t, err)

	// Verify that PKCS#1 v1.5 verification fails for PSS signature
	err = verifyKeySignature(expectedMsg, sig, hash.SHA256, signature.RSA, [][]byte{rawCert})
	assert.Error(t, err)
}

func TestRSAPSSVsPKCS1v15(t *testing.T) {
	clientRandom := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	serverRandom := []byte{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	publicKey := []byte{0x10, 0x11, 0x12, 0x13}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Generate certificate
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		PublicKey:    &key.PublicKey,
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	assert.NoError(t, err)

	expectedMsg := valueKeyMessage(clientRandom, serverRandom, publicKey, elliptic.X25519)

	// Generate and verify PKCS#1 v1.5 signature
	pkcs1Sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA)
	assert.NoError(t, err)
	err = verifyKeySignature(expectedMsg, pkcs1Sig, hash.SHA256, signature.RSA, [][]byte{rawCert})
	assert.NoError(t, err)

	// Generate and verify PSS signature
	pssSig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
		key, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
	assert.NoError(t, err)
	err = verifyKeySignature(expectedMsg, pssSig, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, [][]byte{rawCert})
	assert.NoError(t, err)

	// Verify cross-verification fails
	err = verifyKeySignature(expectedMsg, pkcs1Sig, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, [][]byte{rawCert})
	assert.Error(t, err, "PKCS#1 v1.5 signature should not verify as PSS")

	err = verifyKeySignature(expectedMsg, pssSig, hash.SHA256, signature.RSA, [][]byte{rawCert})
	assert.Error(t, err, "PSS signature should not verify as PKCS#1 v1.5")
}

func TestRSAPSSRSAEVariants(t *testing.T) {
	clientRandom := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	serverRandom := []byte{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	publicKey := []byte{0x10, 0x11, 0x12, 0x13}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Generate certificate with rsaEncryption OID (standard RSA cert)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		PublicKey:    &key.PublicKey,
	}
	rawCert, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	assert.NoError(t, err)

	expectedMsg := valueKeyMessage(clientRandom, serverRandom, publicKey, elliptic.X25519)

	// Test RSA-PSS RSAE variants (work with standard RSA certs)
	// Note: We don't test RSA_PSS_PSS variants here because they require id-RSASSA-PSS OID certs,
	// which Go's x509.CreateCertificate doesn't support creating (and can't parse properly either).
	// OID validation is tested separately in TestCertificateOIDValidation.
	testCases := []struct {
		name     string
		hashAlgo hash.Algorithm
		sigAlgo  signature.Algorithm
	}{
		{"RSA_PSS_RSAE_SHA256", hash.SHA256, signature.RSA_PSS_RSAE_SHA256},
		{"RSA_PSS_RSAE_SHA384", hash.SHA384, signature.RSA_PSS_RSAE_SHA384},
		{"RSA_PSS_RSAE_SHA512", hash.SHA512, signature.RSA_PSS_RSAE_SHA512},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Generate signature
			sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
				key, tc.hashAlgo, tc.sigAlgo)
			assert.NoError(t, err)
			assert.NotNil(t, sig)
			assert.True(t, len(sig) > 0, "Signature should not be empty")

			// Verify signature
			err = verifyKeySignature(expectedMsg, sig, tc.hashAlgo, tc.sigAlgo, [][]byte{rawCert})
			assert.NoError(t, err, "Signature verification should succeed")

			// Verify IsPSS() returns true
			assert.True(t, tc.sigAlgo.IsPSS(), "Should be identified as PSS algorithm")

			// Verify GetPSSHash() returns correct hash
			assert.Equal(t, tc.hashAlgo, tc.sigAlgo.GetPSSHash(), "Hash extraction should match")
		})
	}
}

func TestCertificateOIDValidation(t *testing.T) {
	clientRandom := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	serverRandom := []byte{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	publicKey := []byte{0x10, 0x11, 0x12, 0x13}

	// Load standard RSA key and cert (has rsaEncryption OID)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	rsaEncryptionCert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		PublicKey:    &rsaKey.PublicKey,
	}
	rsaEncryptionCertBytes, err := x509.CreateCertificate(
		rand.Reader, rsaEncryptionCert, rsaEncryptionCert, &rsaKey.PublicKey, rsaKey,
	)
	assert.NoError(t, err)

	// Load RSA-PSS cert (has id-RSASSA-PSS OID)
	// We use a locally generated RSA-PSS cert since Go's x509.CreateCertificate doesn't support creating them.
	// We use the regular RSA key for signing because Go can't parse RSA-PSS private keys either.
	// For OID validation testing, only the cert's OID matters, not which key was used to sign.
	pssCertBlock, _ := pem.Decode([]byte(rsaPSSCertificate))
	pssCertBytes := pssCertBlock.Bytes

	expectedMsg := valueKeyMessage(clientRandom, serverRandom, publicKey, elliptic.X25519)

	t.Run("RSAE_with_rsaEncryption_OID_succeeds", func(t *testing.T) {
		// Generate signature with RSAE algorithm using rsaEncryption cert
		sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
			rsaKey, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
		assert.NoError(t, err)

		// Should succeed: RSAE + rsaEncryption OID is valid per RFC 8446
		err = verifyKeySignature(
			expectedMsg, sig, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, [][]byte{rsaEncryptionCertBytes},
		)
		assert.NoError(t, err)
	})

	t.Run("PSS_with_idRSASSAPSS_OID_succeeds", func(t *testing.T) {
		t.Skip("Go's x509 library cannot extract public key from RSA-PSS certificates (OID 1.2.840.113549.1.1.10)")
		// This test would verify that PSS + id-RSASSA-PSS OID is valid per RFC 8446,
		// but Go's crypto/x509 doesn't fully support parsing RSA-PSS certs.
		// The important validation (that mismatches are rejected) is tested in other cases.
	})

	t.Run("PSS_with_rsaEncryption_OID_fails", func(t *testing.T) {
		// Generate signature with PSS algorithm
		sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
			rsaKey, hash.SHA256, signature.RSA_PSS_PSS_SHA256)
		assert.NoError(t, err)

		// Should fail: PSS algorithm requires id-RSASSA-PSS OID, not rsaEncryption
		err = verifyKeySignature(
			expectedMsg, sig, hash.SHA256, signature.RSA_PSS_PSS_SHA256, [][]byte{rsaEncryptionCertBytes},
		)
		assert.Error(t, err)
		assert.ErrorIs(t, err, errInvalidCertificateOID)
	})

	t.Run("RSAE_with_idRSASSAPSS_OID_fails", func(t *testing.T) {
		// Generate signature with RSAE algorithm
		sig, err := generateKeySignature(clientRandom, serverRandom, publicKey, elliptic.X25519,
			rsaKey, hash.SHA256, signature.RSA_PSS_RSAE_SHA256)
		assert.NoError(t, err)

		// Should fail: RSAE algorithm requires rsaEncryption OID, not id-RSASSA-PSS
		err = verifyKeySignature(expectedMsg, sig, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, [][]byte{pssCertBytes})
		assert.Error(t, err)
		assert.ErrorIs(t, err, errInvalidCertificateOID)
	})
}

func TestValidateCertificateSignatureAlgorithms(t *testing.T) {
	// Helper to create a test certificate with specific signature algorithm
	createTestCert := func(sigAlg x509.SignatureAlgorithm, isCA bool) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:       big.NewInt(1),
			SignatureAlgorithm: sigAlg,
			IsCA:               isCA,
		}
	}

	t.Run("Empty allowed list passes", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false),
		}
		err := validateCertificateSignatureAlgorithms(certs, nil)
		assert.NoError(t, err)
	})

	t.Run("Single cert with allowed algorithm passes", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false),
			createTestCert(x509.SHA256WithRSA, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA},
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("Single cert with disallowed algorithm fails", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false),
			createTestCert(x509.SHA256WithRSA, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA384, Signature: signature.ECDSA}, // Different algorithm
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.ErrorIs(t, err, errInvalidCertificateSignatureAlgorithm)
	})

	t.Run("Root certificate is not validated", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false), // Leaf - validated
			createTestCert(x509.SHA384WithRSA, true),  // Root - NOT validated
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA}, // Only allows SHA256
		}
		// Should pass because root (SHA384) is not validated
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("Multi-cert chain with all allowed algorithms passes", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false), // Leaf
			createTestCert(x509.SHA384WithRSA, false), // Intermediate
			createTestCert(x509.SHA512WithRSA, true),  // Root (not validated)
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA},
			{Hash: hash.SHA384, Signature: signature.RSA},
			// SHA512 not needed since root is not validated
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("Multi-cert chain with one disallowed intermediate fails", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, false), // Leaf - allowed
			createTestCert(x509.SHA384WithRSA, false), // Intermediate - NOT allowed
			createTestCert(x509.SHA512WithRSA, true),  // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA}, // Only allows SHA256
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.ErrorIs(t, err, errInvalidCertificateSignatureAlgorithm)
	})

	t.Run("ECDSA certificates", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.ECDSAWithSHA256, false),
			createTestCert(x509.ECDSAWithSHA384, false),
			createTestCert(x509.ECDSAWithSHA512, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.ECDSA},
			{Hash: hash.SHA384, Signature: signature.ECDSA},
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("RSA-PSS certificates", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSAPSS, false),
			createTestCert(x509.SHA384WithRSAPSS, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA_PSS_RSAE_SHA256},
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("Ed25519 certificates", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.PureEd25519, false),
			createTestCert(x509.PureEd25519, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.None, Signature: signature.Ed25519},
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})

	t.Run("Unsupported certificate algorithm", func(t *testing.T) {
		certs := []*x509.Certificate{
			createTestCert(x509.MD5WithRSA, false), // MD5 not supported
			createTestCert(x509.SHA256WithRSA, true),
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA256, Signature: signature.RSA},
		}
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.Error(t, err)
		// Should error from FromCertificate, not from algorithm mismatch
	})

	t.Run("Single cert chain does not validate", func(t *testing.T) {
		// Single cert is treated as self-signed root, which is not validated
		certs := []*x509.Certificate{
			createTestCert(x509.SHA256WithRSA, true), // Root
		}
		allowed := []signaturehash.Algorithm{
			{Hash: hash.SHA384, Signature: signature.ECDSA}, // Different algorithm
		}
		// Should pass because single root cert is not validated
		err := validateCertificateSignatureAlgorithms(certs, allowed)
		assert.NoError(t, err)
	})
}

// A valid signature must not authenticate a different scheme, or an empty digest
// in place of the handshake transcript (ANT-2026-0Q4PYECH).
func TestHandshakeSignatureSchemeBinding(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaKey, err := ecdsa.GenerateKey(cryptoelliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	message := []byte("handshake transcript")
	cases := []struct {
		name        string
		key         crypto.Signer
		hash        hash.Algorithm
		signature   signature.Algorithm
		signingHash hash.Algorithm
		pss         bool
		valid       bool
	}{
		{"RSA", rsaKey, hash.SHA256, signature.RSA, hash.SHA256, false, true},
		{"ECDSA", ecdsaKey, hash.SHA256, signature.ECDSA, hash.SHA256, false, true},
		{"Ed25519", edKey, hash.Ed25519, signature.Ed25519, hash.Ed25519, false, true},
		{"RSA PSS", rsaKey, hash.SHA256, signature.RSA_PSS_RSAE_SHA256, hash.SHA256, true, true},
		{"RSA labeled ECDSA", rsaKey, hash.SHA256, signature.ECDSA, hash.SHA256, false, false},
		{"ECDSA labeled RSA", ecdsaKey, hash.SHA256, signature.RSA, hash.SHA256, false, false},
		{"Ed25519 labeled ECDSA", edKey, hash.SHA256, signature.ECDSA, hash.Ed25519, false, false},
		{"Ed25519 wrong hash", edKey, hash.SHA256, signature.Ed25519, hash.Ed25519, false, false},
		{"RSA empty digest labeled Ed25519", rsaKey, hash.Ed25519, signature.Ed25519, hash.None, false, false},
		{"RSA empty digest scheme 0801", rsaKey, hash.Ed25519, signature.RSA, hash.None, false, false},
		{"RSA no hash", rsaKey, hash.None, signature.RSA, hash.None, false, false},
		{"RSA unknown hash", rsaKey, hash.Algorithm(255), signature.RSA, hash.None, false, false},
		{"ECDSA empty digest", ecdsaKey, hash.Ed25519, signature.ECDSA, hash.None, false, false},
		{"RSA PSS wrong hash", rsaKey, hash.SHA384, signature.RSA_PSS_RSAE_SHA256, hash.SHA384, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(1)}
			cert, certErr := x509.CreateCertificate(rand.Reader, template, template, tc.key.Public(), tc.key)
			require.NoError(t, certErr)
			digest := tc.signingHash.Digest(message)
			if tc.signingHash == hash.Ed25519 {
				digest = message
			}
			var opts crypto.SignerOpts = tc.signingHash.CryptoHash()
			if tc.pss {
				opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: tc.signingHash.CryptoHash()}
			}
			sig, signErr := tc.key.Sign(rand.Reader, digest, opts)
			require.NoError(t, signErr)
			keyErr := verifyKeySignature(message, sig, tc.hash, tc.signature, [][]byte{cert})
			certVerifyErr := verifyCertificateVerify(message, tc.hash, tc.signature, sig, [][]byte{cert})
			if tc.valid {
				require.NoError(t, keyErr)
				require.NoError(t, certVerifyErr)
				require.Error(t, verifyKeySignature([]byte("changed transcript"), sig, tc.hash, tc.signature, [][]byte{cert}))
				require.Error(t, verifyCertificateVerify([]byte("changed transcript"), tc.hash, tc.signature, sig, [][]byte{cert}))
			} else {
				require.ErrorIs(t, keyErr, errInvalidSignatureAlgorithm)
				require.ErrorIs(t, certVerifyErr, errInvalidSignatureAlgorithm)
				_, keySignErr := generateKeySignature(nil, nil, nil, elliptic.X25519, tc.key, tc.hash, tc.signature)
				require.ErrorIs(t, keySignErr, errInvalidSignatureAlgorithm)
				_, certSignErr := generateCertificateVerify(message, tc.key, tc.hash, tc.signature)
				require.ErrorIs(t, certSignErr, errInvalidSignatureAlgorithm)
			}
		})
	}
}

func TestPeerRSAKeySizeLimit(t *testing.T) {
	issuer, err := ecdsa.GenerateKey(cryptoelliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	issuerDER, err := x509.CreateCertificate(rand.Reader, template, template, issuer.Public(), issuer)
	require.NoError(t, err)
	for _, bits := range []int{2048, 8191, 8192, 8193, 131072} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			// An attacker needs only a public modulus, not an expensive RSA keypair.
			modulus := new(big.Int).Lsh(big.NewInt(1), uint(bits-1)) //nolint:gosec // fixed positive test sizes
			modulus.Add(modulus, big.NewInt(1))
			key := &rsa.PublicKey{N: modulus, E: 65537}
			der, certErr := x509.CreateCertificate(rand.Reader, template, template, key, issuer)
			require.NoError(t, certErr)
			_, parseErr := loadCerts([][]byte{der})
			if bits > maxPeerRSAKeyBits {
				require.ErrorIs(t, parseErr, errPeerRSAKeyTooLarge)
			} else {
				require.NoError(t, parseErr)
			}
			for _, algorithm := range []signature.Algorithm{signature.RSA, signature.RSA_PSS_RSAE_SHA256} {
				keyErr := verifyKeySignature([]byte("handshake"), nil, hash.SHA256, algorithm, [][]byte{der})
				verifyErr := verifyCertificateVerify([]byte("handshake"), hash.SHA256, algorithm, nil, [][]byte{der})
				expected := errKeySignatureMismatch
				if bits > maxPeerRSAKeyBits {
					expected = errPeerRSAKeyTooLarge
				}
				require.ErrorIs(t, keyErr, expected)
				require.ErrorIs(t, verifyErr, expected)
			}
			if bits > maxPeerRSAKeyBits {
				// Also reject oversized intermediate keys before x509 chain verification.
				chain := [][]byte{issuerDER, der}
				_, clientErr := verifyClientCert(chain, nil, nil)
				_, serverErr := verifyServerCert(chain, nil, "", nil)
				require.ErrorIs(t, clientErr, errPeerRSAKeyTooLarge)
				require.ErrorIs(t, serverErr, errPeerRSAKeyTooLarge)
			}
		})
	}
}
