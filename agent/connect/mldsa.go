// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connect

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"filippo.io/mldsa"
)

// ML-DSA (FIPS 204) OIDs from NIST (RFC 9881).
//
//	id-ml-dsa-65  OID ::= 2.16.840.1.101.3.4.3.18
//	id-ml-dsa-87  OID ::= 2.16.840.1.101.3.4.3.19
//
// Note: id-ml-dsa-44 (not used here) is 2.16.840.1.101.3.4.3.17.
var (
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// pemBlockTypeMLDSA is the PEM block type for ML-DSA private key seeds.
const pemBlockTypeMLDSA = "ML-DSA PRIVATE KEY"

// IsMLDSAKeyType returns true if the given key type string represents an ML-DSA
// post-quantum key type.
func IsMLDSAKeyType(keyType string) bool {
	return keyType == PrivateKeyTypeMLDSA65 || keyType == PrivateKeyTypeMLDSA87
}

// mldsaParams returns the ML-DSA parameter set for the given key type string.
func mldsaParams(keyType string) (*mldsa.Parameters, error) {
	switch keyType {
	case PrivateKeyTypeMLDSA65:
		return mldsa.MLDSA65(), nil
	case PrivateKeyTypeMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return nil, fmt.Errorf("unknown ML-DSA key type: %s", keyType)
	}
}

// mldsaOID returns the ASN.1 OID for the given ML-DSA key type.
func mldsaOID(keyType string) (asn1.ObjectIdentifier, error) {
	switch keyType {
	case PrivateKeyTypeMLDSA65:
		return oidMLDSA65, nil
	case PrivateKeyTypeMLDSA87:
		return oidMLDSA87, nil
	default:
		return nil, fmt.Errorf("unknown ML-DSA key type: %s", keyType)
	}
}

// mldsaOIDForPublicKey returns the OID for an ML-DSA public key by checking its parameters.
func mldsaOIDForPublicKey(pk *mldsa.PublicKey) (asn1.ObjectIdentifier, error) {
	params := pk.Parameters()
	switch {
	case params == mldsa.MLDSA65():
		return oidMLDSA65, nil
	case params == mldsa.MLDSA87():
		return oidMLDSA87, nil
	default:
		return nil, fmt.Errorf("unknown ML-DSA parameter set")
	}
}

// mldsaKeyTypeForOID returns the key type string for the given OID.
func mldsaKeyTypeForOID(oid asn1.ObjectIdentifier) (string, error) {
	switch {
	case oid.Equal(oidMLDSA65):
		return PrivateKeyTypeMLDSA65, nil
	case oid.Equal(oidMLDSA87):
		return PrivateKeyTypeMLDSA87, nil
	default:
		return "", fmt.Errorf("unknown ML-DSA OID: %v", oid)
	}
}

// generateMLDSAKey generates a new ML-DSA private key for the given key type
// ("ml-dsa-65" or "ml-dsa-87") and returns the crypto.Signer and PEM-encoded
// private key seed.
func generateMLDSAKey(keyType string) (crypto.Signer, string, error) {
	params, err := mldsaParams(keyType)
	if err != nil {
		return nil, "", err
	}

	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, "", fmt.Errorf("error generating ML-DSA key: %w", err)
	}

	pemBlock, err := marshalMLDSAPrivateKey(sk)
	if err != nil {
		return nil, "", err
	}

	return sk, pemBlock, nil
}

// marshalMLDSAPrivateKey encodes an ML-DSA private key to PEM format using
// the 32-byte seed representation with the OID in the PEM headers.
func marshalMLDSAPrivateKey(sk *mldsa.PrivateKey) (string, error) {
	oid, err := mldsaOIDForPublicKey(sk.PublicKey())
	if err != nil {
		return "", fmt.Errorf("error determining ML-DSA OID: %w", err)
	}

	// Encode using a PKCS#8-like structure:
	// SEQUENCE {
	//   INTEGER 0  (version)
	//   SEQUENCE { OID }  (algorithm)
	//   OCTET STRING { OCTET STRING { seed } }  (private key)
	// }
	type pkcs8 struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey asn1.RawValue
	}

	// The inner private key is an OCTET STRING wrapping the seed
	innerKey, err := asn1.Marshal(sk.Bytes())
	if err != nil {
		return "", fmt.Errorf("error marshaling ML-DSA seed: %w", err)
	}

	derBytes, err := asn1.Marshal(pkcs8{
		Version: 0,
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: oid,
		},
		PrivateKey: asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagOctetString,
			IsCompound: false,
			Bytes:      innerKey,
		},
	})
	if err != nil {
		return "", fmt.Errorf("error marshaling ML-DSA private key: %w", err)
	}

	var buf bytes.Buffer
	err = pem.Encode(&buf, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: derBytes,
	})
	if err != nil {
		return "", fmt.Errorf("error encoding ML-DSA private key PEM: %w", err)
	}

	return buf.String(), nil
}

// parseMLDSAPrivateKeyPKCS8 attempts to parse an ML-DSA private key from
// PKCS#8 DER bytes.
func parseMLDSAPrivateKeyPKCS8(der []byte) (*mldsa.PrivateKey, error) {
	type pkcs8 struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey asn1.RawValue
	}

	var key pkcs8
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil {
		return nil, fmt.Errorf("error parsing PKCS#8 structure: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after PKCS#8 structure")
	}

	keyType, err := mldsaKeyTypeForOID(key.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}

	params, err := mldsaParams(keyType)
	if err != nil {
		return nil, err
	}

	// Unwrap the OCTET STRING containing the seed
	var seed []byte
	_, err = asn1.Unmarshal(key.PrivateKey.Bytes, &seed)
	if err != nil {
		return nil, fmt.Errorf("error parsing ML-DSA seed from PKCS#8: %w", err)
	}

	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("error creating ML-DSA private key from seed: %w", err)
	}

	return sk, nil
}

// marshalMLDSAPublicKeyPKIX encodes an ML-DSA public key in SubjectPublicKeyInfo
// (PKIX) DER format.
func marshalMLDSAPublicKeyPKIX(pk *mldsa.PublicKey) ([]byte, error) {
	oid, err := mldsaOIDForPublicKey(pk)
	if err != nil {
		return nil, err
	}

	// SubjectPublicKeyInfo ::= SEQUENCE {
	//   algorithm AlgorithmIdentifier,
	//   subjectPublicKey BIT STRING
	// }
	type subjectPublicKeyInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: oid,
		},
		PublicKey: asn1.BitString{
			Bytes:     pk.Bytes(),
			BitLength: len(pk.Bytes()) * 8,
		},
	})
}

// MarshalMLDSAPublicKeyPKIXBytes is a public alias for marshalMLDSAPublicKeyPKIX
// for use by other packages that need to encode ML-DSA public keys.
func MarshalMLDSAPublicKeyPKIXBytes(pk *mldsa.PublicKey) ([]byte, error) {
	return marshalMLDSAPublicKeyPKIX(pk)
}

// MLDSAKeyId computes a key identifier for an ML-DSA public key by hashing
// its PKIX-encoded form with SHA-256, consistent with the KeyId function
// for classical keys.
func MLDSAKeyId(pk *mldsa.PublicKey) ([]byte, error) {
	bs, err := marshalMLDSAPublicKeyPKIX(pk)
	if err != nil {
		return nil, err
	}
	kID := sha256.Sum256(bs)
	return kID[:], nil
}

// tbsCertificate is the ASN.1 TBSCertificate structure (RFC 5280 Section 4.1).
type tbsCertificate struct {
	Version            int `asn1:"explicit,tag:0,default:0"`
	SerialNumber       *big.Int
	Signature          pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           validity
	Subject            asn1.RawValue
	SubjectPublicKey   asn1.RawValue
	AuthorityKeyId     asn1.RawValue `asn1:"optional,explicit,tag:3"`
}

type validity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

// MLDSACertificateTemplate holds the fields needed to create an ML-DSA
// certificate. This is used because Go's x509.CreateCertificate does not
// yet support ML-DSA keys.
type MLDSACertificateTemplate struct {
	SerialNumber *big.Int
	Subject      pkix.Name
	NotBefore    time.Time
	NotAfter     time.Time
	IsCA         bool
	MaxPathLen   int
	MaxPathLenZero bool

	// URIs for SAN extension
	URIs        []*url.URL
	DNSNames    []string
	IPAddresses []net.IP

	// Key identifiers
	AuthorityKeyId []byte
	SubjectKeyId   []byte

	// Key usage
	KeyUsage    x509.KeyUsage
	ExtKeyUsage []x509.ExtKeyUsage
}

// CreateMLDSACertificate creates a DER-encoded X.509 certificate signed with
// an ML-DSA key. This is necessary because Go's crypto/x509 package does not
// yet support ML-DSA signature algorithms.
func CreateMLDSACertificate(template *MLDSACertificateTemplate, parent *MLDSACertificateTemplate, publicKey *mldsa.PublicKey, signer *mldsa.PrivateKey) ([]byte, error) {
	signerPubKey := signer.PublicKey()
	sigOID, err := mldsaOIDForPublicKey(signerPubKey)
	if err != nil {
		return nil, err
	}
	sigAlgo := pkix.AlgorithmIdentifier{Algorithm: sigOID}

	// Encode the public key
	pubKeyDER, err := marshalMLDSAPublicKeyPKIX(publicKey)
	if err != nil {
		return nil, fmt.Errorf("error encoding public key: %w", err)
	}

	// Build extensions
	extensions, err := buildMLDSACertExtensions(template)
	if err != nil {
		return nil, err
	}

	// Encode subject and issuer
	issuerTemplate := template
	if parent != nil {
		issuerTemplate = parent
	}

	subjectDER, err := asn1.Marshal(template.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("error encoding subject: %w", err)
	}
	issuerDER, err := asn1.Marshal(issuerTemplate.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("error encoding issuer: %w", err)
	}

	// Build TBSCertificate manually using raw ASN.1
	tbsDER, err := buildTBSCertificateDER(
		template.SerialNumber,
		sigAlgo,
		issuerDER,
		template.NotBefore, template.NotAfter,
		subjectDER,
		pubKeyDER,
		extensions,
	)
	if err != nil {
		return nil, fmt.Errorf("error building TBSCertificate: %w", err)
	}

	// Sign the TBSCertificate
	sig, err := signer.Sign(rand.Reader, tbsDER, &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("error signing certificate: %w", err)
	}

	// Build the final Certificate structure
	// Certificate ::= SEQUENCE {
	//   tbsCertificate     TBSCertificate,
	//   signatureAlgorithm AlgorithmIdentifier,
	//   signatureValue     BIT STRING
	// }
	certDER, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		SigAlgo   pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:     asn1.RawValue{FullBytes: tbsDER},
		SigAlgo: sigAlgo,
		Signature: asn1.BitString{
			Bytes:     sig,
			BitLength: len(sig) * 8,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("error encoding certificate: %w", err)
	}

	return certDER, nil
}

// buildTBSCertificateDER constructs the DER-encoded TBSCertificate.
func buildTBSCertificateDER(
	serialNumber *big.Int,
	sigAlgo pkix.AlgorithmIdentifier,
	issuerDER []byte,
	notBefore, notAfter time.Time,
	subjectDER []byte,
	publicKeyDER []byte,
	extensions []pkix.Extension,
) ([]byte, error) {
	// Version [0] EXPLICIT INTEGER
	versionBytes, err := asn1.Marshal(2) // v3
	if err != nil {
		return nil, err
	}

	// Validity
	validityBytes, err := asn1.Marshal(validity{
		NotBefore: notBefore,
		NotAfter:  notAfter,
	})
	if err != nil {
		return nil, err
	}

	// Signature algorithm
	sigAlgoBytes, err := asn1.Marshal(sigAlgo)
	if err != nil {
		return nil, err
	}

	// Serial number
	serialBytes, err := asn1.Marshal(serialNumber)
	if err != nil {
		return nil, err
	}

	// Extensions [3] EXPLICIT SEQUENCE OF Extension
	var extBytes []byte
	if len(extensions) > 0 {
		var extsInner []byte
		for _, ext := range extensions {
			extDER, err := asn1.Marshal(ext)
			if err != nil {
				return nil, err
			}
			extsInner = append(extsInner, extDER...)
		}
		// Wrap in SEQUENCE
		extsSeq, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      extsInner,
		})
		if err != nil {
			return nil, err
		}
		// Wrap in [3] EXPLICIT
		extBytes, err = asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        3,
			IsCompound: true,
			Bytes:      extsSeq,
		})
		if err != nil {
			return nil, err
		}
	}

	// Build the TBS SEQUENCE
	var tbsInner []byte
	// version [0] EXPLICIT
	v0, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      versionBytes,
	})
	if err != nil {
		return nil, err
	}
	tbsInner = append(tbsInner, v0...)
	tbsInner = append(tbsInner, serialBytes...)
	tbsInner = append(tbsInner, sigAlgoBytes...)
	tbsInner = append(tbsInner, issuerDER...)
	tbsInner = append(tbsInner, validityBytes...)
	tbsInner = append(tbsInner, subjectDER...)
	tbsInner = append(tbsInner, publicKeyDER...)
	tbsInner = append(tbsInner, extBytes...)

	// Wrap in SEQUENCE
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      tbsInner,
	})
}


// buildMLDSACertExtensions creates the X.509v3 extensions for an ML-DSA certificate.
func buildMLDSACertExtensions(template *MLDSACertificateTemplate) ([]pkix.Extension, error) {
	var extensions []pkix.Extension

	// Basic Constraints
	if template.IsCA {
		type basicConstraints struct {
			IsCA       bool `asn1:"optional"`
			MaxPathLen int  `asn1:"optional"`
		}
		bc := basicConstraints{IsCA: true}
		if template.MaxPathLenZero {
			bc.MaxPathLen = 0
		} else {
			bc.MaxPathLen = template.MaxPathLen
		}
		bcBytes, err := asn1.Marshal(bc)
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 19}, // basicConstraints
			Critical: true,
			Value:    bcBytes,
		})
	}

	// Key Usage
	if template.KeyUsage != 0 {
		kuBytes, err := marshalKeyUsage(template.KeyUsage)
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 15}, // keyUsage
			Critical: true,
			Value:    kuBytes,
		})
	}

	// Extended Key Usage
	if len(template.ExtKeyUsage) > 0 {
		ekuBytes, err := marshalExtKeyUsage(template.ExtKeyUsage)
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 37}, // extKeyUsage
			Value: ekuBytes,
		})
	}

	// Subject Key Identifier
	if len(template.SubjectKeyId) > 0 {
		skiBytes, err := asn1.Marshal(template.SubjectKeyId)
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 14}, // subjectKeyIdentifier
			Value: skiBytes,
		})
	}

	// Authority Key Identifier
	if len(template.AuthorityKeyId) > 0 {
		type authorityKeyIdentifier struct {
			ID []byte `asn1:"optional,tag:0"`
		}
		akiBytes, err := asn1.Marshal(authorityKeyIdentifier{ID: template.AuthorityKeyId})
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 35}, // authorityKeyIdentifier
			Value: akiBytes,
		})
	}

	// Subject Alternative Name
	if len(template.URIs) > 0 || len(template.DNSNames) > 0 || len(template.IPAddresses) > 0 {
		sanBytes, err := x509_marshalSANs(template.DNSNames, nil, template.IPAddresses, template.URIs)
		if err != nil {
			return nil, err
		}
		// Mark as critical if this is a leaf cert (no Subject typically)
		critical := !template.IsCA
		extensions = append(extensions, pkix.Extension{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 17}, // subjectAltName
			Critical: critical,
			Value:    sanBytes,
		})
	}

	return extensions, nil
}

// marshalKeyUsage encodes x509.KeyUsage as an ASN.1 BIT STRING.
func marshalKeyUsage(ku x509.KeyUsage) ([]byte, error) {
	// KeyUsage is a BIT STRING where bits are:
	// 0: digitalSignature
	// 1: contentCommitment (nonRepudiation)
	// 2: keyEncipherment
	// 3: dataEncipherment
	// 4: keyAgreement
	// 5: keyCertSign
	// 6: cRLSign
	// 7: encipherOnly
	// 8: decipherOnly
	var a [2]byte
	if ku&x509.KeyUsageDigitalSignature != 0 {
		a[0] |= 0x80
	}
	if ku&x509.KeyUsageContentCommitment != 0 {
		a[0] |= 0x40
	}
	if ku&x509.KeyUsageKeyEncipherment != 0 {
		a[0] |= 0x20
	}
	if ku&x509.KeyUsageDataEncipherment != 0 {
		a[0] |= 0x10
	}
	if ku&x509.KeyUsageKeyAgreement != 0 {
		a[0] |= 0x08
	}
	if ku&x509.KeyUsageCertSign != 0 {
		a[0] |= 0x04
	}
	if ku&x509.KeyUsageCRLSign != 0 {
		a[0] |= 0x02
	}
	if ku&x509.KeyUsageEncipherOnly != 0 {
		a[0] |= 0x01
	}
	if ku&x509.KeyUsageDecipherOnly != 0 {
		a[1] |= 0x80
	}

	// Determine how many bytes and padding bits
	bitLen := 9
	numBytes := 2
	if a[1] == 0 {
		bitLen = 8
		numBytes = 1
		// Check actual used bits
		for i := 7; i >= 0; i-- {
			if a[0]&(1<<uint(i)) != 0 {
				break
			}
			bitLen--
		}
		if bitLen == 0 {
			bitLen = 1
		}
	}

	bs := asn1.BitString{
		Bytes:     a[:numBytes],
		BitLength: bitLen,
	}
	return asn1.Marshal(bs)
}

// marshalExtKeyUsage encodes extended key usage OIDs.
func marshalExtKeyUsage(ekus []x509.ExtKeyUsage) ([]byte, error) {
	var oids []asn1.ObjectIdentifier
	for _, eku := range ekus {
		switch eku {
		case x509.ExtKeyUsageServerAuth:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1})
		case x509.ExtKeyUsageClientAuth:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2})
		case x509.ExtKeyUsageCodeSigning:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3})
		case x509.ExtKeyUsageEmailProtection:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4})
		case x509.ExtKeyUsageTimeStamping:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8})
		case x509.ExtKeyUsageOCSPSigning:
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9})
		default:
			return nil, fmt.Errorf("unsupported extended key usage: %v", eku)
		}
	}
	return asn1.Marshal(oids)
}

// CreateMLDSACertificateRequest creates a DER-encoded PKCS#10 CSR signed with
// an ML-DSA key.
func CreateMLDSACertificateRequest(template *x509.CertificateRequest, signer *mldsa.PrivateKey) ([]byte, error) {
	sigOID, err := mldsaOIDForPublicKey(signer.PublicKey())
	if err != nil {
		return nil, err
	}
	sigAlgo := pkix.AlgorithmIdentifier{Algorithm: sigOID}

	// Encode the public key for the CSR
	pubKeyDER, err := marshalMLDSAPublicKeyPKIX(signer.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("error encoding public key: %w", err)
	}

	// Build subject
	subjectDER, err := asn1.Marshal(template.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("error encoding subject: %w", err)
	}

	// Build attributes with extensions from template
	var attrBytes []byte
	if len(template.ExtraExtensions) > 0 || len(template.URIs) > 0 || len(template.DNSNames) > 0 {
		var exts []pkix.Extension
		exts = append(exts, template.ExtraExtensions...)

		// Build SAN extension if URIs or DNSNames are provided
		if len(template.URIs) > 0 || len(template.DNSNames) > 0 {
			sanBytes, err := x509_marshalSANs(template.DNSNames, nil, template.IPAddresses, template.URIs)
			if err != nil {
				return nil, err
			}
			exts = append(exts, pkix.Extension{
				Id:       asn1.ObjectIdentifier{2, 5, 29, 17},
				Critical: true,
				Value:    sanBytes,
			})
		}

		// extensionRequest OID
		extReqOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}
		extsEncoded, err := asn1.Marshal(exts)
		if err != nil {
			return nil, err
		}

		type attribute struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue
		}
		attr := attribute{
			Type: extReqOID,
			Values: asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSet,
				IsCompound: true,
				Bytes:      extsEncoded,
			},
		}
		attrDER, err := asn1.Marshal(attr)
		if err != nil {
			return nil, err
		}
		attrBytes = attrDER
	}

	// Build CertificationRequestInfo
	// CertificationRequestInfo ::= SEQUENCE {
	//   version       INTEGER { v1(0) },
	//   subject       Name,
	//   subjectPKInfo SubjectPublicKeyInfo,
	//   attributes    [0] Attributes
	// }
	versionBytes, err := asn1.Marshal(0) // v1
	if err != nil {
		return nil, err
	}

	var criInner []byte
	criInner = append(criInner, versionBytes...)
	criInner = append(criInner, subjectDER...)
	criInner = append(criInner, pubKeyDER...)

	// attributes [0] IMPLICIT
	if len(attrBytes) > 0 {
		a0, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      attrBytes,
		})
		if err != nil {
			return nil, err
		}
		criInner = append(criInner, a0...)
	} else {
		// Empty attributes [0]
		a0, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      nil,
		})
		if err != nil {
			return nil, err
		}
		criInner = append(criInner, a0...)
	}

	criDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      criInner,
	})
	if err != nil {
		return nil, err
	}

	// Sign the CertificationRequestInfo
	sig, err := signer.Sign(rand.Reader, criDER, &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("error signing CSR: %w", err)
	}

	// Build the CertificationRequest
	// CertificationRequest ::= SEQUENCE {
	//   certificationRequestInfo  CertificationRequestInfo,
	//   signatureAlgorithm        AlgorithmIdentifier,
	//   signature                 BIT STRING
	// }
	sigAlgoBytes, err := asn1.Marshal(sigAlgo)
	if err != nil {
		return nil, err
	}
	sigBitString, err := asn1.Marshal(asn1.BitString{
		Bytes:     sig,
		BitLength: len(sig) * 8,
	})
	if err != nil {
		return nil, err
	}

	var csrInner []byte
	csrInner = append(csrInner, criDER...)
	csrInner = append(csrInner, sigAlgoBytes...)
	csrInner = append(csrInner, sigBitString...)

	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      csrInner,
	})
}

// PEMEncodeMLDSACertificate PEM-encodes a DER-encoded ML-DSA certificate.
func PEMEncodeMLDSACertificate(der []byte) (string, error) {
	var buf bytes.Buffer
	err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err != nil {
		return "", fmt.Errorf("error encoding certificate PEM: %w", err)
	}
	return buf.String(), nil
}

// PEMEncodeMLDSACSR PEM-encodes a DER-encoded ML-DSA CSR.
func PEMEncodeMLDSACSR(der []byte) (string, error) {
	var buf bytes.Buffer
	err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err != nil {
		return "", fmt.Errorf("error encoding CSR PEM: %w", err)
	}
	return buf.String(), nil
}

// ParseMLDSAPublicKeyFromRawSPKI extracts an ML-DSA public key from a raw
// SubjectPublicKeyInfo DER structure. This is needed because Go's x509 parser
// sets PublicKey to nil for unknown key types.
func ParseMLDSAPublicKeyFromRawSPKI(spki []byte) (*mldsa.PublicKey, error) {
	type subjectPublicKeyInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}

	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(spki, &info)
	if err != nil {
		return nil, fmt.Errorf("error parsing SPKI: %w", err)
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data after SPKI")
	}

	keyType, err := mldsaKeyTypeForOID(info.Algorithm.Algorithm)
	if err != nil {
		return nil, err
	}

	params, err := mldsaParams(keyType)
	if err != nil {
		return nil, err
	}

	return mldsa.NewPublicKey(params, info.PublicKey.Bytes)
}

// CreateMLDSACertificateWithClassicalPublicKey creates a certificate where
// the subject's public key is a classical (EC/RSA) key but the certificate
// is signed with an ML-DSA key. This is used when an ML-DSA CA signs leaf
// certificates for services that use classical keys.
func CreateMLDSACertificateWithClassicalPublicKey(
	template *MLDSACertificateTemplate,
	parent *MLDSACertificateTemplate,
	classicalPublicKey crypto.PublicKey,
	signer *mldsa.PrivateKey,
) ([]byte, error) {
	signerPubKey := signer.PublicKey()
	sigOID, err := mldsaOIDForPublicKey(signerPubKey)
	if err != nil {
		return nil, err
	}
	sigAlgo := pkix.AlgorithmIdentifier{Algorithm: sigOID}

	// Use Go's standard x509 marshaling for the classical public key
	pubKeyDER, err := x509.MarshalPKIXPublicKey(classicalPublicKey)
	if err != nil {
		return nil, fmt.Errorf("error encoding classical public key: %w", err)
	}

	// Build extensions
	extensions, err := buildMLDSACertExtensions(template)
	if err != nil {
		return nil, err
	}

	// Encode subject and issuer
	issuerTemplate := template
	if parent != nil {
		issuerTemplate = parent
	}

	subjectDER, err := asn1.Marshal(template.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("error encoding subject: %w", err)
	}
	issuerDER, err := asn1.Marshal(issuerTemplate.Subject.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("error encoding issuer: %w", err)
	}

	// Build TBSCertificate
	tbsDER, err := buildTBSCertificateDER(
		template.SerialNumber,
		sigAlgo,
		issuerDER,
		template.NotBefore, template.NotAfter,
		subjectDER,
		pubKeyDER,
		extensions,
	)
	if err != nil {
		return nil, fmt.Errorf("error building TBSCertificate: %w", err)
	}

	// Sign the TBSCertificate
	sig, err := signer.Sign(rand.Reader, tbsDER, &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("error signing certificate: %w", err)
	}

	// Build the final Certificate structure
	certDER, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		SigAlgo   pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:     asn1.RawValue{FullBytes: tbsDER},
		SigAlgo: sigAlgo,
		Signature: asn1.BitString{
			Bytes:     sig,
			BitLength: len(sig) * 8,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("error encoding certificate: %w", err)
	}

	return certDER, nil
}
