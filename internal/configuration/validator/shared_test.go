// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestValidateTLSConfig(t *testing.T) {
	var (
		config, configDefault *schema.TLS
	)

	assert.EqualError(t, ValidateTLSConfig(config, configDefault), "must provide configDefault")

	configDefault = &schema.TLS{}

	assert.NoError(t, ValidateTLSConfig(config, configDefault))

	config = &schema.TLS{}

	assert.NoError(t, ValidateTLSConfig(config, configDefault))

	config.PrivateKey = keyRSA2048
	config.CertificateChain = certRSA4096

	assert.EqualError(t, ValidateTLSConfig(config, configDefault), "option 'certificate_chain' is invalid: provided certificate chain does not contain the public key for the private key provided")

	cryptoDir := filepath.Join("..", "test_resources", "crypto")
	cert2048Path := filepath.Join(cryptoDir, "rsa.2048.crt")
	key2048Path := filepath.Join(cryptoDir, "rsa.2048.pem")
	key4096Path := filepath.Join(cryptoDir, "rsa.4096.pem")
	missingPath := filepath.Join(t.TempDir(), "missing.pem")

	testCases := []struct {
		name string
		have *schema.TLS
		err  string
	}{
		{
			name: "ShouldAllowValidCertificateAndKeyPaths",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       key2048Path,
			},
		},
		{
			name: "ShouldRejectBothInlineAndPathCertificateChain",
			have: &schema.TLS{
				CertificateChain:     certRSA2048,
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       key2048Path,
			},
			err: "option 'certificate_chain' and 'certificate_chain_path' can't be configured at the same time",
		},
		{
			name: "ShouldRejectBothInlineAndPathPrivateKey",
			have: &schema.TLS{
				PrivateKey:           keyRSA2048,
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       key2048Path,
			},
			err: "option 'private_key' and 'private_key_path' can't be configured at the same time",
		},
		{
			name: "ShouldRejectCertificateChainPathWithoutPrivateKeyPath",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
			},
			err: "option 'private_key_path' must be configured when 'certificate_chain_path' is configured",
		},
		{
			name: "ShouldRejectCertificateChainPathWithInlinePrivateKey",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
				PrivateKey:           keyRSA2048,
			},
			err: "option 'private_key_path' must be configured when 'certificate_chain_path' is configured",
		},
		{
			name: "ShouldRejectPrivateKeyPathWithoutCertificateChainPath",
			have: &schema.TLS{
				PrivateKeyPath: key2048Path,
			},
			err: "option 'certificate_chain_path' must be configured when 'private_key_path' is configured",
		},
		{
			name: "ShouldRejectPrivateKeyPathWithInlineCertificateChain",
			have: &schema.TLS{
				CertificateChain: certRSA2048,
				PrivateKeyPath:   key2048Path,
			},
			err: "option 'certificate_chain_path' must be configured when 'private_key_path' is configured",
		},
		{
			name: "ShouldRejectMissingCertificateChainPath",
			have: &schema.TLS{
				CertificateChainPath: missingPath,
				PrivateKeyPath:       key2048Path,
			},
			err: "option 'certificate_chain_path' with path '" + missingPath + "' refers to a file that doesn't exist",
		},
		{
			name: "ShouldRejectMissingPrivateKeyPath",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       missingPath,
			},
			err: "option 'private_key_path' with path '" + missingPath + "' refers to a file that doesn't exist",
		},
		{
			name: "ShouldRejectDirectoryCertificateChainPath",
			have: &schema.TLS{
				CertificateChainPath: cryptoDir,
				PrivateKeyPath:       key2048Path,
			},
			err: "option 'certificate_chain_path' with path '" + cryptoDir + "' refers to a directory but it should refer to a file",
		},
		{
			name: "ShouldRejectDirectoryPrivateKeyPath",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       cryptoDir,
			},
			err: "option 'private_key_path' with path '" + cryptoDir + "' refers to a directory but it should refer to a file",
		},
		{
			name: "ShouldRejectMismatchedKeyPairPaths",
			have: &schema.TLS{
				CertificateChainPath: cert2048Path,
				PrivateKeyPath:       key4096Path,
			},
			err: "option combination of 'certificate_chain_path' and 'private_key_path' is invalid: tls: private key does not match public key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTLSConfig(tc.have, &schema.TLS{})
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}
