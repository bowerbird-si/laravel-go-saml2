package saml2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"strings"
)

const (
	minRSABits = 2048
	maxRSABits = 8192
)

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSecp256r1     = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidSecp384r1     = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
)

// SignatureAlgorithm identifies a supported asymmetric XML-DSig / HTTP-Redirect signature algorithm.
// SHA-1 (rsa-sha1, dsa-sha1), HMAC, and unknown URIs are unconditionally rejected.
type SignatureAlgorithm string

const (
	// SignatureRSASHA256 is RSA PKCS#1 v1.5 with SHA-256.
	SignatureRSASHA256 SignatureAlgorithm = AlgRSASHA256
	// SignatureRSASHA384 is RSA PKCS#1 v1.5 with SHA-384.
	SignatureRSASHA384 SignatureAlgorithm = AlgRSASHA384
	// SignatureRSASHA512 is RSA PKCS#1 v1.5 with SHA-512.
	SignatureRSASHA512 SignatureAlgorithm = AlgRSASHA512
	// SignatureECDSASHA256 is ECDSA P-256 with SHA-256 (IEEE P1363 raw r || s).
	SignatureECDSASHA256 SignatureAlgorithm = AlgECDSASHA256
	// SignatureECDSASHA384 is ECDSA P-384 with SHA-384 (IEEE P1363 raw r || s).
	SignatureECDSASHA384 SignatureAlgorithm = AlgECDSASHA384
)

// ParseSignatureAlgorithm parses an XML-DSig signature algorithm URI, rejecting SHA-1, HMAC, and unknown URIs.
func ParseSignatureAlgorithm(uri string) (SignatureAlgorithm, error) {
	switch SignatureAlgorithm(uri) {
	case SignatureRSASHA256, SignatureRSASHA384, SignatureRSASHA512, SignatureECDSASHA256, SignatureECDSASHA384:
		return SignatureAlgorithm(uri), nil
	default:
		return "", newErrorf(ErrUnsupportedAlgorithm, "%q", uri)
	}
}

// URI returns the XML-DSig algorithm URI.
func (a SignatureAlgorithm) URI() string { return string(a) }

// DefaultAllowedSignatureAlgorithms returns the default pinned allowlist (RSA-SHA256/384/512, ECDSA-SHA256/384).
func DefaultAllowedSignatureAlgorithms() []SignatureAlgorithm {
	return []SignatureAlgorithm{
		SignatureRSASHA256,
		SignatureRSASHA384,
		SignatureRSASHA512,
		SignatureECDSASHA256,
		SignatureECDSASHA384,
	}
}

// DigestAlgorithm identifies a supported XML-DSig SHA-2 digest algorithm (SHA-1 is rejected).
type DigestAlgorithm string

const (
	// DigestAlgSHA256 is SHA-256.
	DigestAlgSHA256 DigestAlgorithm = DigestSHA256
	// DigestAlgSHA384 is SHA-384.
	DigestAlgSHA384 DigestAlgorithm = DigestSHA384
	// DigestAlgSHA512 is SHA-512.
	DigestAlgSHA512 DigestAlgorithm = DigestSHA512
)

// ParseDigestAlgorithm parses an XML-DSig digest algorithm URI, rejecting SHA-1 and unknown URIs.
func ParseDigestAlgorithm(uri string) (DigestAlgorithm, error) {
	switch DigestAlgorithm(uri) {
	case DigestAlgSHA256, DigestAlgSHA384, DigestAlgSHA512:
		return DigestAlgorithm(uri), nil
	default:
		return "", newErrorf(ErrUnsupportedAlgorithm, "%q", uri)
	}
}

// URI returns the XML-DSig digest algorithm URI.
func (d DigestAlgorithm) URI() string { return string(d) }

// Compute computes the cryptographic digest of data.
func (d DigestAlgorithm) Compute(data []byte) ([]byte, error) {
	switch d {
	case DigestAlgSHA256:
		sum := sha256.Sum256(data)
		return sum[:], nil
	case DigestAlgSHA384:
		sum := sha512.Sum384(data)
		return sum[:], nil
	case DigestAlgSHA512:
		sum := sha512.Sum512(data)
		return sum[:], nil
	default:
		return nil, newErrorf(ErrUnsupportedAlgorithm, "%q", string(d))
	}
}

// Secret holds a sensitive string (such as an SP private key PEM) that is always
// redacted in fmt formatting, slog logging, and JSON marshaling.
type Secret struct {
	value string
}

// NewSecret wraps a sensitive string value.
func NewSecret(value string) Secret { return Secret{value: value} }

// Value returns the underlying secret string.
func (s Secret) Value() string { return s.value }

// IsEmpty reports whether the secret contains no non-whitespace characters.
func (s Secret) IsEmpty() bool { return strings.TrimSpace(s.value) == "" }

// String returns a redacted placeholder.
func (s Secret) String() string { return "[REDACTED]" }

// GoString returns a redacted Go-syntax placeholder.
func (s Secret) GoString() string { return "saml2.Secret{[REDACTED]}" }

// Format writes the redacted placeholder for every fmt verb.
func (s Secret) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[REDACTED]") }

// LogValue returns a redacted slog value.
func (s Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalJSON encodes a redacted placeholder rather than the secret value.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal("[REDACTED]") }

// X509Certificate is a validated X.509 certificate used for SAML 2.0 signature verification
// and SP metadata publication. Its public key is strictly checked on load (RSA 2048-8192 bits
// with odd exponent 3..2^33 and NULL/absent rsaEncryption params, or EC P-256 / P-384).
type X509Certificate struct {
	der    []byte
	cert   *x509.Certificate
	rsaPub *rsa.PublicKey
	ecPub  *ecdsa.PublicKey
	kind   string
}

// ParseX509Certificate parses an X.509 certificate from PEM (`-----BEGIN CERTIFICATE-----`)
// or raw single/multi-line Base64.
//
// PHP equivalent: OneLogin\Saml2\Utils::formatCert().
func ParseX509Certificate(input string) (*X509Certificate, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, newError(ErrInvalidKey, "X.509 certificate input is empty")
	}

	if strings.Contains(trimmed, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, newError(ErrInvalidKey, "invalid X.509 PEM encoding")
		}
		if strings.TrimSpace(string(rest)) != "" {
			return nil, newError(ErrInvalidKey, "unexpected trailing data after X.509 PEM block")
		}
		if block.Type != "CERTIFICATE" {
			return nil, newErrorf(ErrInvalidKey, "unsupported PEM label %q; expected CERTIFICATE", block.Type)
		}
		return ParseX509CertificateDER(block.Bytes)
	}

	compact := stripASCIIWhitespace(trimmed)
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, newError(ErrInvalidKey, "invalid X.509 base64")
	}
	return ParseX509CertificateDER(der)
}

// ParseX509CertificateDER parses and strictly validates an X.509 certificate from raw DER bytes.
//
// Validates the outer X.509 Certificate DER structure (TBS, signatureAlgorithm, signatureValue)
// with zero trailing bytes, extracts SubjectPublicKeyInfo, and enforces strict key bounds
// (RSA 2048-8192 significant bits with odd exponent 3..2^33 and NULL/absent rsaEncryption
// parameters, or ECDSA P-256 / P-384 uncompressed point on curve).
func ParseX509CertificateDER(derBytes []byte) (*X509Certificate, error) {
	if len(derBytes) == 0 {
		return nil, newError(ErrInvalidKey, "X.509 DER is empty")
	}

	spkiDER, err := extractX509CertSPKI(derBytes)
	if err != nil {
		return nil, err
	}

	rsaPub, ecPub, kind, err := validateSPKIDER(spkiDER)
	if err != nil {
		return nil, err
	}

	derCopy := make([]byte, len(derBytes))
	copy(derCopy, derBytes)

	cert, err := x509.ParseCertificate(derCopy)
	if err != nil {
		// Pinned IdP certificates are trusted by exact DER bytes and validated SPKI;
		// retain a synthetic *x509.Certificate view when non-key extensions fail strict
		// Go x509 extension decoding.
		spkiCopy := make([]byte, len(spkiDER))
		copy(spkiCopy, spkiDER)
		var pub any = rsaPub
		if ecPub != nil {
			pub = ecPub
		}
		cert = &x509.Certificate{
			Raw:                     derCopy,
			RawSubjectPublicKeyInfo: spkiCopy,
			PublicKey:               pub,
		}
	}

	return &X509Certificate{
		der:    derCopy,
		cert:   cert,
		rsaPub: rsaPub,
		ecPub:  ecPub,
		kind:   kind,
	}, nil
}

func extractX509CertSPKI(derBytes []byte) ([]byte, error) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(derBytes, &outer)
	if err != nil || len(rest) != 0 || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence || !outer.IsCompound {
		return nil, newError(ErrInvalidKey, "invalid X.509 certificate DER")
	}

	// Outer Certificate SEQUENCE = tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, signatureValue BIT STRING.
	var tbs, sigAlg, sigVal asn1.RawValue
	cur := outer.Bytes
	cur, err = asn1.Unmarshal(cur, &tbs)
	if err != nil || tbs.Class != asn1.ClassUniversal || tbs.Tag != asn1.TagSequence || !tbs.IsCompound {
		return nil, newError(ErrInvalidKey, "invalid X.509 tbsCertificate DER")
	}
	cur, err = asn1.Unmarshal(cur, &sigAlg)
	if err != nil || sigAlg.Class != asn1.ClassUniversal || sigAlg.Tag != asn1.TagSequence || !sigAlg.IsCompound {
		return nil, newError(ErrInvalidKey, "invalid X.509 signatureAlgorithm DER")
	}
	cur, err = asn1.Unmarshal(cur, &sigVal)
	if err != nil || len(cur) != 0 || sigVal.Class != asn1.ClassUniversal || sigVal.Tag != asn1.TagBitString {
		return nil, newError(ErrInvalidKey, "invalid X.509 signatureValue DER")
	}

	// tbsCertificate SEQUENCE:
	//   [0] EXPLICIT version OPTIONAL,
	//   serialNumber INTEGER,
	//   signature AlgorithmIdentifier,
	//   issuer Name,
	//   validity Validity,
	//   subject Name,
	//   subjectPublicKeyInfo SubjectPublicKeyInfo,
	//   ... optional fields
	tcur := tbs.Bytes
	var field asn1.RawValue
	nextCur, err := asn1.Unmarshal(tcur, &field)
	if err != nil {
		return nil, newError(ErrInvalidKey, "invalid X.509 tbsCertificate fields")
	}
	if field.Class == asn1.ClassContextSpecific && field.Tag == 0 && field.IsCompound {
		tcur = nextCur
		nextCur, err = asn1.Unmarshal(tcur, &field)
		if err != nil {
			return nil, newError(ErrInvalidKey, "invalid X.509 serialNumber")
		}
	}
	// field is now serialNumber (INTEGER).
	if field.Class != asn1.ClassUniversal || field.Tag != asn1.TagInteger {
		return nil, newError(ErrInvalidKey, "invalid X.509 serialNumber")
	}
	tcur = nextCur

	// Skip signature, issuer, validity, subject (4 SEQUENCEs).
	for range 4 {
		tcur, err = asn1.Unmarshal(tcur, &field)
		if err != nil || field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence || !field.IsCompound {
			return nil, newError(ErrInvalidKey, "invalid X.509 tbsCertificate header")
		}
	}

	// Read subjectPublicKeyInfo (SEQUENCE).
	var spkiRaw asn1.RawValue
	tcur, err = asn1.Unmarshal(tcur, &spkiRaw)
	if err != nil || spkiRaw.Class != asn1.ClassUniversal || spkiRaw.Tag != asn1.TagSequence || !spkiRaw.IsCompound {
		return nil, newError(ErrInvalidKey, "invalid X.509 SubjectPublicKeyInfo")
	}

	// Consume any remaining optional TBS fields strictly to end of tbsCertificate.
	for len(tcur) > 0 {
		tcur, err = asn1.Unmarshal(tcur, &field)
		if err != nil {
			return nil, newError(ErrInvalidKey, "trailing garbage in X.509 tbsCertificate")
		}
	}

	return spkiRaw.FullBytes, nil
}

type spkiASN1 struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type pkcs1RSAPublicKeyASN1 struct {
	N *big.Int
	E *big.Int
}

func validateSPKIDER(spkiBytes []byte) (*rsa.PublicKey, *ecdsa.PublicKey, string, error) {
	var spki spkiASN1
	rest, err := asn1.Unmarshal(spkiBytes, &spki)
	if err != nil || len(rest) != 0 {
		return nil, nil, "", newError(ErrInvalidKey, "invalid SPKI DER")
	}
	if spki.PublicKey.BitLength%8 != 0 {
		return nil, nil, "", newError(ErrInvalidKey, "SPKI subjectPublicKey is not byte-aligned")
	}
	keyBytes := spki.PublicKey.Bytes

	if spki.Algorithm.Algorithm.Equal(oidRSAEncryption) {
		// RFC 3279 §2.3.1: rsaEncryption parameters MUST be NULL (absence tolerated).
		paramBytes := spki.Algorithm.Parameters.FullBytes
		if len(paramBytes) > 0 && !bytes.Equal(paramBytes, []byte{0x05, 0x00}) {
			return nil, nil, "", newError(ErrInvalidKey, "rsaEncryption SPKI parameters must be NULL")
		}
		var pkcs1 pkcs1RSAPublicKeyASN1
		krest, err := asn1.Unmarshal(keyBytes, &pkcs1)
		if err != nil || len(krest) != 0 || pkcs1.N == nil || pkcs1.E == nil {
			return nil, nil, "", newError(ErrInvalidKey, "invalid PKCS#1 RSA key DER")
		}
		if err := validateRSAPublicNumbers(pkcs1.N, pkcs1.E); err != nil {
			return nil, nil, "", err
		}
		pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
		if err != nil {
			return nil, nil, "", newError(ErrInvalidKey, "invalid RSA SPKI public key")
		}
		pub, ok := pubAny.(*rsa.PublicKey)
		if !ok || pub == nil {
			return nil, nil, "", newError(ErrInvalidKey, "certificate does not contain an RSA public key")
		}
		return pub, nil, fmt.Sprintf("RSA-%dbit", pkcs1.N.BitLen()), nil
	}

	if spki.Algorithm.Algorithm.Equal(oidECPublicKey) {
		if len(spki.Algorithm.Parameters.FullBytes) == 0 {
			return nil, nil, "", newError(ErrInvalidKey, "EC SPKI is missing curve parameter OID")
		}
		var curveOID asn1.ObjectIdentifier
		crest, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curveOID)
		if err != nil || len(crest) != 0 {
			return nil, nil, "", newError(ErrInvalidKey, "invalid EC curve OID")
		}
		pubAny, err := x509.ParsePKIXPublicKey(spkiBytes)
		if err != nil {
			return nil, nil, "", newError(ErrInvalidKey, "invalid EC SPKI public key")
		}
		pub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok || pub == nil {
			return nil, nil, "", newError(ErrInvalidKey, "certificate does not contain an ECDSA public key")
		}
		switch {
		case curveOID.Equal(oidSecp256r1):
			if pub.Curve != elliptic.P256() || len(keyBytes) != 65 || keyBytes[0] != 0x04 {
				return nil, nil, "", newError(ErrInvalidKey, "P-256 SPKI key must be an uncompressed 65-byte point")
			}
			if _, err := pub.ECDH(); err != nil {
				return nil, nil, "", newError(ErrInvalidKey, "P-256 public key point is invalid")
			}
			return nil, pub, "ECDSA-P256", nil
		case curveOID.Equal(oidSecp384r1):
			if pub.Curve != elliptic.P384() || len(keyBytes) != 97 || keyBytes[0] != 0x04 {
				return nil, nil, "", newError(ErrInvalidKey, "P-384 SPKI key must be an uncompressed 97-byte point")
			}
			if _, err := pub.ECDH(); err != nil {
				return nil, nil, "", newError(ErrInvalidKey, "P-384 public key point is invalid")
			}
			return nil, pub, "ECDSA-P384", nil
		default:
			return nil, nil, "", newErrorf(ErrInvalidKey, "unsupported EC curve OID %q", curveOID.String())
		}
	}

	return nil, nil, "", newErrorf(ErrInvalidKey, "unsupported SPKI algorithm OID %q", spki.Algorithm.Algorithm.String())
}

func validateRSAPublicNumbers(n, e *big.Int) error {
	if n == nil || n.Sign() <= 0 {
		return newError(ErrInvalidKey, "RSA modulus must be positive")
	}
	bits := n.BitLen()
	if bits < minRSABits || bits > maxRSABits {
		return newErrorf(ErrInvalidKey, "RSA key modulus is %d bits; %d to %d bits required", bits, minRSABits, maxRSABits)
	}
	if e == nil || e.Sign() <= 0 || e.Bit(0) == 0 || e.BitLen() < 2 || e.BitLen() > 33 {
		return newError(ErrInvalidKey, "RSA public exponent must be odd and between 3 and 2^33")
	}
	return nil
}

// DER returns a copy of the certificate's raw DER bytes.
func (c *X509Certificate) DER() []byte {
	if c == nil {
		return nil
	}
	out := make([]byte, len(c.der))
	copy(out, c.der)
	return out
}

// RawCertificate returns the parsed *x509.Certificate.
func (c *X509Certificate) RawCertificate() *x509.Certificate {
	if c == nil {
		return nil
	}
	return c.cert
}

// Base64 returns the single-line Base64 representation suitable for <ds:X509Certificate>.
func (c *X509Certificate) Base64() string {
	if c == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(c.der)
}

// PEM returns the standard PEM representation (`-----BEGIN CERTIFICATE-----`).
func (c *X509Certificate) PEM() string {
	if c == nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
}

// Equal reports whether c and other contain identical DER bytes.
func (c *X509Certificate) Equal(other *X509Certificate) bool {
	if c == nil || other == nil {
		return c == other
	}
	return bytes.Equal(c.der, other.der)
}

// Verify verifies signature over message using algorithm and this certificate's public key.
// RSA uses PKCS#1 v1.5; ECDSA uses XML-DSig 1.1 fixed-width IEEE P1363 raw r || s.
func (c *X509Certificate) Verify(algorithm SignatureAlgorithm, message, signature []byte) error {
	if c == nil {
		return newError(ErrInvalidSignature, "")
	}
	switch algorithm {
	case SignatureRSASHA256:
		if c.rsaPub == nil {
			return newError(ErrInvalidSignature, "")
		}
		sum := sha256.Sum256(message)
		if err := rsa.VerifyPKCS1v15(c.rsaPub, crypto.SHA256, sum[:], signature); err != nil {
			return newError(ErrInvalidSignature, "")
		}
		return nil
	case SignatureRSASHA384:
		if c.rsaPub == nil {
			return newError(ErrInvalidSignature, "")
		}
		sum := sha512.Sum384(message)
		if err := rsa.VerifyPKCS1v15(c.rsaPub, crypto.SHA384, sum[:], signature); err != nil {
			return newError(ErrInvalidSignature, "")
		}
		return nil
	case SignatureRSASHA512:
		if c.rsaPub == nil {
			return newError(ErrInvalidSignature, "")
		}
		sum := sha512.Sum512(message)
		if err := rsa.VerifyPKCS1v15(c.rsaPub, crypto.SHA512, sum[:], signature); err != nil {
			return newError(ErrInvalidSignature, "")
		}
		return nil
	case SignatureECDSASHA256:
		if c.ecPub == nil || c.ecPub.Curve != elliptic.P256() {
			return newError(ErrInvalidSignature, "")
		}
		sum := sha256.Sum256(message)
		return verifyECDSAP1363(c.ecPub, sum[:], signature, 32)
	case SignatureECDSASHA384:
		if c.ecPub == nil || c.ecPub.Curve != elliptic.P384() {
			return newError(ErrInvalidSignature, "")
		}
		sum := sha512.Sum384(message)
		return verifyECDSAP1363(c.ecPub, sum[:], signature, 48)
	default:
		return newError(ErrInvalidSignature, "")
	}
}

func verifyECDSAP1363(pub *ecdsa.PublicKey, digest, sig []byte, coordSize int) error {
	if len(sig) != coordSize*2 {
		return newError(ErrInvalidSignature, "")
	}
	r := new(big.Int).SetBytes(sig[:coordSize])
	s := new(big.Int).SetBytes(sig[coordSize:])
	order := pub.Curve.Params().N
	if r.Sign() <= 0 || r.Cmp(order) >= 0 || s.Sign() <= 0 || s.Cmp(order) >= 0 {
		return newError(ErrInvalidSignature, "")
	}
	if !ecdsa.Verify(pub, digest, r, s) {
		return newError(ErrInvalidSignature, "")
	}
	return nil
}

// String returns a redacted representation of c.
func (c *X509Certificate) String() string {
	if c == nil {
		return "saml2.X509Certificate{<nil>}"
	}
	return fmt.Sprintf("saml2.X509Certificate{DERLen:%d, KeyKind:%q}", len(c.der), c.kind)
}

// GoString returns a redacted Go-syntax representation of c.
func (c *X509Certificate) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c *X509Certificate) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }

// LogValue returns a redacted slog value.
func (c *X509Certificate) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON encodes only key kind and DER length.
func (c *X509Certificate) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		DERLen  int    `json:"der_len"`
		KeyKind string `json:"key_kind"`
	}{DERLen: len(c.der), KeyKind: c.kind})
}

// SigningKey holds a Service Provider asymmetric private key (RSA 2048-8192, ECDSA P-256,
// or ECDSA P-384). Private key material is never printed in String, GoString, Format,
// LogValue, MarshalJSON, or error messages.
type SigningKey struct {
	rsaKey *rsa.PrivateKey
	ecKey  *ecdsa.PrivateKey
	kind   string
}

// ParseSigningKeyPEM parses a private key from PEM (`PRIVATE KEY` PKCS#8, `RSA PRIVATE KEY`
// PKCS#1, or `EC PRIVATE KEY` SEC1). Key material is never echoed in errors.
func ParseSigningKeyPEM(pemInput string) (*SigningKey, error) {
	trimmed := strings.TrimSpace(pemInput)
	if trimmed == "" {
		return nil, newError(ErrInvalidKey, "private key PEM is empty")
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil {
		return nil, newError(ErrInvalidKey, "invalid private key PEM encoding")
	}
	defer clear(block.Bytes)
	if strings.TrimSpace(string(rest)) != "" {
		return nil, newError(ErrInvalidKey, "unexpected trailing data after private key PEM block")
	}

	switch block.Type {
	case "PRIVATE KEY":
		return ParseSigningKeyPKCS8DER(block.Bytes)
	case "RSA PRIVATE KEY":
		return ParseSigningKeyRSAPKCS1DER(block.Bytes)
	case "EC PRIVATE KEY":
		return parseSigningKeyECSEC1DER(block.Bytes)
	default:
		return nil, newErrorf(ErrInvalidKey, "unsupported private key PEM label %q; expected PRIVATE KEY, RSA PRIVATE KEY, or EC PRIVATE KEY", block.Type)
	}
}

// ParseSigningKeyPKCS8DER parses a PKCS#8 DER private key (RSA >= 2048-bit, P-256, or P-384).
func ParseSigningKeyPKCS8DER(derBytes []byte) (*SigningKey, error) {
	key, err := x509.ParsePKCS8PrivateKey(derBytes)
	if err != nil {
		return nil, newError(ErrInvalidKey, "unsupported or invalid PKCS#8 private key (expected RSA >= 2048-bit, P-256, or P-384)")
	}
	return signingKeyFromCrypto(key)
}

// ParseSigningKeyRSAPKCS1DER parses a PKCS#1 DER RSA private key.
func ParseSigningKeyRSAPKCS1DER(derBytes []byte) (*SigningKey, error) {
	key, err := x509.ParsePKCS1PrivateKey(derBytes)
	if err != nil {
		return nil, newError(ErrInvalidKey, "invalid PKCS#1 RSA private key DER")
	}
	return signingKeyFromCrypto(key)
}

func parseSigningKeyECSEC1DER(derBytes []byte) (*SigningKey, error) {
	key, err := x509.ParseECPrivateKey(derBytes)
	if err != nil {
		return nil, newError(ErrInvalidKey, "invalid SEC1 EC private key DER")
	}
	return signingKeyFromCrypto(key)
}

// NewSigningKey wraps a Go *rsa.PrivateKey or *ecdsa.PrivateKey after validating key bounds.
func NewSigningKey(signer crypto.Signer) (*SigningKey, error) {
	return signingKeyFromCrypto(signer)
}

func signingKeyFromCrypto(key any) (*SigningKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k == nil {
			return nil, newError(ErrInvalidKey, "RSA private key is nil")
		}
		if err := validateRSAPublicNumbers(k.N, big.NewInt(int64(k.E))); err != nil {
			return nil, err
		}
		if err := k.Validate(); err != nil {
			return nil, newError(ErrInvalidKey, "RSA private key failed validation")
		}
		return &SigningKey{rsaKey: k, kind: "RSA"}, nil
	case *ecdsa.PrivateKey:
		if k == nil {
			return nil, newError(ErrInvalidKey, "ECDSA private key is nil")
		}
		switch k.Curve {
		case elliptic.P256():
			return &SigningKey{ecKey: k, kind: "ECDSA-P256"}, nil
		case elliptic.P384():
			return &SigningKey{ecKey: k, kind: "ECDSA-P384"}, nil
		default:
			return nil, newError(ErrInvalidKey, "unsupported ECDSA curve (expected P-256 or P-384)")
		}
	default:
		return nil, newError(ErrInvalidKey, "unsupported private key type (expected RSA, P-256, or P-384)")
	}
}

// Signer returns the underlying crypto.Signer (useful for crewjam/saml interop).
func (k *SigningKey) Signer() crypto.Signer {
	if k == nil {
		return nil
	}
	if k.rsaKey != nil {
		return k.rsaKey
	}
	return k.ecKey
}

// DefaultAlgorithm returns the default SignatureAlgorithm matching this key type.
func (k *SigningKey) DefaultAlgorithm() SignatureAlgorithm {
	if k == nil {
		return SignatureRSASHA256
	}
	switch k.kind {
	case "ECDSA-P256":
		return SignatureECDSASHA256
	case "ECDSA-P384":
		return SignatureECDSASHA384
	default:
		return SignatureRSASHA256
	}
}

// Supports reports whether k can sign with algorithm.
func (k *SigningKey) Supports(algorithm SignatureAlgorithm) bool {
	if k == nil {
		return false
	}
	switch k.kind {
	case "RSA":
		return algorithm == SignatureRSASHA256 || algorithm == SignatureRSASHA384 || algorithm == SignatureRSASHA512
	case "ECDSA-P256":
		return algorithm == SignatureECDSASHA256
	case "ECDSA-P384":
		return algorithm == SignatureECDSASHA384
	default:
		return false
	}
}

// Sign signs message using algorithm. ECDSA outputs XML-DSig 1.1 fixed-width IEEE P1363 raw r || s.
func (k *SigningKey) Sign(algorithm SignatureAlgorithm, message []byte) ([]byte, error) {
	if k == nil {
		return nil, newError(ErrSigningFailed, "signing key is nil")
	}
	switch algorithm {
	case SignatureRSASHA256:
		if k.rsaKey == nil {
			return nil, newErrorf(ErrSigningFailed, "signing key type does not match requested algorithm %q", algorithm.URI())
		}
		sum := sha256.Sum256(message)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.rsaKey, crypto.SHA256, sum[:])
		if err != nil {
			return nil, newError(ErrSigningFailed, "RSA-SHA256 signing failed")
		}
		return sig, nil
	case SignatureRSASHA384:
		if k.rsaKey == nil {
			return nil, newErrorf(ErrSigningFailed, "signing key type does not match requested algorithm %q", algorithm.URI())
		}
		sum := sha512.Sum384(message)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.rsaKey, crypto.SHA384, sum[:])
		if err != nil {
			return nil, newError(ErrSigningFailed, "RSA-SHA384 signing failed")
		}
		return sig, nil
	case SignatureRSASHA512:
		if k.rsaKey == nil {
			return nil, newErrorf(ErrSigningFailed, "signing key type does not match requested algorithm %q", algorithm.URI())
		}
		sum := sha512.Sum512(message)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.rsaKey, crypto.SHA512, sum[:])
		if err != nil {
			return nil, newError(ErrSigningFailed, "RSA-SHA512 signing failed")
		}
		return sig, nil
	case SignatureECDSASHA256:
		if k.ecKey == nil || k.ecKey.Curve != elliptic.P256() {
			return nil, newErrorf(ErrSigningFailed, "signing key type does not match requested algorithm %q", algorithm.URI())
		}
		sum := sha256.Sum256(message)
		return signECDSAP1363(k.ecKey, sum[:], 32)
	case SignatureECDSASHA384:
		if k.ecKey == nil || k.ecKey.Curve != elliptic.P384() {
			return nil, newErrorf(ErrSigningFailed, "signing key type does not match requested algorithm %q", algorithm.URI())
		}
		sum := sha512.Sum384(message)
		return signECDSAP1363(k.ecKey, sum[:], 48)
	default:
		return nil, newErrorf(ErrUnsupportedAlgorithm, "%q", string(algorithm))
	}
}

func signECDSAP1363(key *ecdsa.PrivateKey, digest []byte, coordSize int) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, newError(ErrSigningFailed, "ECDSA signing failed")
	}
	out := make([]byte, coordSize*2)
	r.FillBytes(out[:coordSize])
	s.FillBytes(out[coordSize:])
	return out, nil
}

// String returns a redacted representation of k.
func (k *SigningKey) String() string {
	if k == nil {
		return "saml2.SigningKey{<nil>}"
	}
	return fmt.Sprintf("saml2.SigningKey{Kind:%q, Material:[REDACTED]}", k.kind)
}

// GoString returns a redacted Go-syntax representation of k.
func (k *SigningKey) GoString() string { return k.String() }

// Format writes the redacted representation for every fmt verb.
func (k *SigningKey) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, k.String()) }

// LogValue returns a redacted slog value.
func (k *SigningKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalJSON encodes only key kind with redacted material.
func (k *SigningKey) MarshalJSON() ([]byte, error) {
	if k == nil {
		return []byte("null"), nil
	}
	return json.Marshal(struct {
		Kind     string `json:"kind"`
		Material string `json:"material"`
	}{Kind: k.kind, Material: "[REDACTED]"})
}

func stripASCIIWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func decodeBase64WhitespaceTolerant(raw string) ([]byte, error) {
	compact := stripASCIIWhitespace(raw)
	out, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, newError(ErrBase64Decode, err.Error())
	}
	return out, nil
}
