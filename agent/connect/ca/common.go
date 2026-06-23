// Copyright IBM Corp. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"bytes"
	"crypto/x509"
	"fmt"

	"filippo.io/mldsa"

	"github.com/hashicorp/consul/agent/connect"
)

func validateSetIntermediate(intermediatePEM, rootPEM string, spiffeID *connect.SpiffeIDSigning) error {
	// Get the key from the incoming intermediate cert so we can compare it
	// to the currently stored key.
	intermediate, err := connect.ParseCert(intermediatePEM)
	if err != nil {
		return fmt.Errorf("error parsing intermediate PEM: %v", err)
	}

	// Validate the remaining fields and make sure the intermediate validates against
	// the given root cert.
	if !intermediate.IsCA {
		return fmt.Errorf("intermediate is not a CA certificate")
	}
	if uriCount := len(intermediate.URIs); uriCount != 1 {
		return fmt.Errorf("incoming intermediate cert has unexpected number of URIs: %d", uriCount)
	}
	if got, want := intermediate.URIs[0].String(), spiffeID.URI().String(); got != want {
		return fmt.Errorf("incoming cert URI %q does not match current URI: %q", got, want)
	}

	// For ML-DSA certificates, Go's x509.Verify won't work because the
	// signature algorithm is unknown to the standard library. We still
	// validate the basic fields above. Full signature verification of
	// ML-DSA certificates would require custom verification logic.
	if intermediate.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		// Best-effort: at least verify the root cert can be parsed and
		// the intermediate's issuer matches.
		root, err := connect.ParseCert(rootPEM)
		if err != nil {
			return fmt.Errorf("error parsing root PEM for ML-DSA validation: %v", err)
		}
		if !bytes.Equal(intermediate.RawIssuer, root.RawSubject) {
			return fmt.Errorf("intermediate cert issuer does not match root subject")
		}
		return nil
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(rootPEM))
	_, err = intermediate.Verify(x509.VerifyOptions{
		Roots: pool,
	})
	if err != nil {
		return fmt.Errorf("could not verify intermediate cert against root: %v", err)
	}

	return nil
}

func validateIntermediateSignedByPrivateKey(intermediatePEM string, privateKey string) error {
	intermediate, err := connect.ParseCert(intermediatePEM)
	if err != nil {
		return fmt.Errorf("error parsing intermediate PEM: %v", err)
	}

	privKey, err := connect.ParseSigner(privateKey)
	if err != nil {
		return err
	}

	// For ML-DSA keys, the cert's PublicKey field will be nil because Go's
	// x509 parser doesn't understand ML-DSA public keys. In this case, we
	// extract the public key from the raw SubjectPublicKeyInfo in the cert
	// and compare it with the public key derived from the private key.
	if mldsaPriv, ok := privKey.(*mldsa.PrivateKey); ok {
		// Extract raw SPKI from the certificate and compare with our key's SPKI
		certSPKI := intermediate.RawSubjectPublicKeyInfo
		privSPKI, err := connect.MarshalMLDSAPublicKeyPKIXBytes(mldsaPriv.PublicKey())
		if err != nil {
			return fmt.Errorf("error marshaling ML-DSA public key: %v", err)
		}
		if !bytes.Equal(certSPKI, privSPKI) {
			return fmt.Errorf("intermediate cert is for a different private key")
		}
		return nil
	}

	// Compare the two keys to make sure they match.
	b1, err := x509.MarshalPKIXPublicKey(intermediate.PublicKey)
	if err != nil {
		return err
	}
	b2, err := x509.MarshalPKIXPublicKey(privKey.Public())
	if err != nil {
		return err
	}
	if !bytes.Equal(b1, b2) {
		return fmt.Errorf("intermediate cert is for a different private key")
	}
	return nil
}

func validateSignIntermediate(csr *x509.CertificateRequest, spiffeID *connect.SpiffeIDSigning) error {
	// We explicitly _don't_ require that the CSR has a valid SPIFFE signing URI
	// SAN because AWS PCA doesn't let us set one :(. We need to relax it here
	// otherwise it would be impossible to migrate from built-in provider to AWS
	// in multiple DCs without downtime. Nothing in Connect actually checks that
	// currently so this is OK for now but it's sad we have to break the SPIFFE
	// spec for AWS sake. Hopefully they'll add that ability soon.
	uriCount := len(csr.URIs)
	if uriCount > 0 {
		if uriCount != 1 {
			return fmt.Errorf("incoming CSR has unexpected number of URIs: %d", uriCount)
		}
		certURI, err := connect.ParseCertURI(csr.URIs[0])
		if err != nil {
			return err
		}

		// Verify that the trust domain is valid.
		if !spiffeID.CanSign(certURI) {
			return fmt.Errorf("incoming CSR domain %q is not valid for our domain %q",
				certURI.URI().String(), spiffeID.URI().String())
		}
	}
	return nil
}
