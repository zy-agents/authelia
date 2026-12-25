// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package validator

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

// ValidateTLSConfig sets the default values and validates a schema.TLS.
func ValidateTLSConfig(config *schema.TLS, configDefault *schema.TLS) (err error) {
	if configDefault == nil {
		return errors.New("must provide configDefault")
	}

	if config == nil {
		return
	}

	if config.ServerName == "" {
		config.ServerName = configDefault.ServerName
	}

	if config.MinimumVersion.Value == 0 {
		config.MinimumVersion.Value = configDefault.MinimumVersion.Value
	}

	if config.MaximumVersion.Value == 0 {
		config.MaximumVersion.Value = configDefault.MaximumVersion.Value
	}

	if config.MinimumVersion.MinVersion() < tls.VersionTLS10 {
		return errors.New("option 'minimum_version' is invalid: minimum version is TLS1.0 but SSL3.0 was configured")
	}

	if config.MinimumVersion.MinVersion() > config.MaximumVersion.MaxVersion() {
		return fmt.Errorf("option combination of 'minimum_version' and 'maximum_version' is invalid: minimum version %s is greater than the maximum version %s", config.MinimumVersion.String(), config.MaximumVersion.String())
	}

	return validateTLSClientCertificates(config)
}

func validateTLSClientCertificates(config *schema.TLS) (err error) {
	if config.CertificateChain.HasCertificates() && config.CertificateChainPath != "" {
		return errors.New("option 'certificate_chain' and 'certificate_chain_path' can't be configured at the same time")
	}

	if config.PrivateKey != nil && config.PrivateKeyPath != "" {
		return errors.New("option 'private_key' and 'private_key_path' can't be configured at the same time")
	}

	if err = validateTLSClientCertificatePaths(config); err != nil {
		return err
	}

	if config.CertificateChain.HasCertificates() && config.PrivateKey != nil && !config.CertificateChain.EqualKey(config.PrivateKey) {
		return errors.New("option 'certificate_chain' is invalid: provided certificate chain does not contain the public key for the private key provided")
	}

	return nil
}

func validateTLSClientCertificatePaths(config *schema.TLS) (err error) {
	if config.CertificateChainPath == "" && config.PrivateKeyPath == "" {
		return nil
	}

	if config.PrivateKeyPath == "" {
		return errors.New("option 'private_key_path' must be configured when 'certificate_chain_path' is configured")
	}

	if config.CertificateChainPath == "" {
		return errors.New("option 'certificate_chain_path' must be configured when 'private_key_path' is configured")
	}

	if err = validateTLSFileExists("certificate_chain_path", config.CertificateChainPath); err != nil {
		return err
	}

	if err = validateTLSFileExists("private_key_path", config.PrivateKeyPath); err != nil {
		return err
	}

	if _, err = tls.LoadX509KeyPair(config.CertificateChainPath, config.PrivateKeyPath); err != nil {
		return fmt.Errorf("option combination of 'certificate_chain_path' and 'private_key_path' is invalid: %w", err)
	}

	return nil
}

func validateTLSFileExists(name, path string) (err error) {
	var info os.FileInfo

	switch info, err = os.Stat(path); {
	case os.IsNotExist(err):
		return fmt.Errorf("option '%s' with path '%s' refers to a file that doesn't exist", name, path)
	case err != nil:
		return fmt.Errorf("option '%s' with path '%s' could not be verified due to a file system error: %w", name, path, err)
	case info.IsDir():
		return fmt.Errorf("option '%s' with path '%s' refers to a directory but it should refer to a file", name, path)
	default:
		return nil
	}
}
