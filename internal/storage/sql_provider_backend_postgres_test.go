// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/authelia/authelia/v4/internal/configuration/schema"
)

func TestNewPostgreSQLProvider(t *testing.T) {
	address, err := schema.NewAddress("tcp://localhost:5432")
	require.NoError(t, err)

	testCases := []struct {
		name string
		have *schema.Configuration
	}{
		{
			"ShouldHandleSimple",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
					},
				},
			},
		},
		{
			"ShouldHandleTLS",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
							TLS: &schema.TLS{
								MinimumVersion: schema.TLSVersion{Value: tls.VersionTLS12},
								MaximumVersion: schema.TLSVersion{Value: tls.VersionTLS13},
							},
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyFull",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode: "verify-full",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCA",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode: "verify-ca",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSRequire",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode: "require",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSDisabled",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode: "disable",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCARootCA",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificates",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.crt",
							Key:             "../configuration/test_resources/crypto/rsa.2048.pem",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificatesFailReadFileCA",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.cert",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.crt",
							Key:             "../configuration/test_resources/crypto/rsa.2048.pem",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificatesFailReadFileKey",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.crt",
							Key:             "../configuration/test_resources/crypto/rsa.2048.key",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificatesFailReadFileCertificate",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.cert",
							Key:             "../configuration/test_resources/crypto/rsa.2048.pem",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificatesFailPair",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.crt",
							Key:             "../configuration/test_resources/crypto/rsa.4096.pem",
						},
					},
				},
			},
		},
		{
			"ShouldHandleLegacyTLSVerifyCAAllCertificatesFailReadCACertificateFromPrivateKey",
			&schema.Configuration{
				Storage: schema.Storage{
					EncryptionKey: "testing-key-only",
					PostgreSQL: &schema.StoragePostgreSQL{
						StorageSQL: schema.StorageSQL{
							Address: &schema.AddressTCP{Address: *address},
						},
						SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
							Mode:            "verify-ca",
							RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.pem",
							Certificate:     "../configuration/test_resources/crypto/rsa.2048.crt",
							Key:             "../configuration/test_resources/crypto/rsa.2048.pem",
						},
					},
				},
			},
		},
	}

	t.Parallel()

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider, _ := NewPostgreSQLProvider(tc.have, x509.NewCertPool())

			assert.NotNil(t, provider)
		})
	}
}

func TestPostgreSQLProviderSessionQueriesShouldUseOrdinalPlaceholders(t *testing.T) {
	address, err := schema.NewAddress("tcp://localhost:5432")
	require.NoError(t, err)

	provider, err := NewPostgreSQLProvider(&schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "testing-key-only",
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
				},
			},
		},
	}, x509.NewCertPool())
	require.NoError(t, err)
	require.NotNil(t, provider)

	testCases := []struct {
		name  string
		query string
	}{
		{"ShouldUseOrdinalPlaceholdersForUpsertSession", provider.sqlUpsertSession},
		{"ShouldUseOrdinalPlaceholdersForSelectSession", provider.sqlSelectSession},
		{"ShouldUseOrdinalPlaceholdersForSelectSessionLive", provider.sqlSelectSessionLive},
		{"ShouldUseOrdinalPlaceholdersForSelectSessionByPublicID", provider.sqlSelectSessionByPublicID},
		{"ShouldUseOrdinalPlaceholdersForSelectSessionSignaturesByUsername", provider.sqlSelectSessionSignaturesByUsername},
		{"ShouldUseOrdinalPlaceholdersForUpdateSessionData", provider.sqlUpdateSessionData},
		{"ShouldUseOrdinalPlaceholdersForUpdateSessionDataIfUnchanged", provider.sqlUpdateSessionDataIfUnchanged},
		{"ShouldUseOrdinalPlaceholdersForUpdateSessionExpiration", provider.sqlUpdateSessionExpiration},
		{"ShouldUseOrdinalPlaceholdersForUpdateSessionSignature", provider.sqlUpdateSessionSignature},
		{"ShouldUseOrdinalPlaceholdersForUpdateSessionDestroyed", provider.sqlUpdateSessionDestroyed},
		{"ShouldUseOrdinalPlaceholdersForDeleteSessionExpired", provider.sqlDeleteSessionExpired},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotContains(t, tc.query, "?")
			assert.Contains(t, tc.query, "$1")
		})
	}
}

func TestPostgreSQLProviderDeviceCodeQueriesShouldUseOrdinalPlaceholders(t *testing.T) {
	address, err := schema.NewAddress("tcp://localhost:5432")
	require.NoError(t, err)

	provider, err := NewPostgreSQLProvider(&schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "testing-key-only",
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
				},
			},
		},
	}, x509.NewCertPool())
	require.NoError(t, err)
	require.NotNil(t, provider)

	testCases := []struct {
		name  string
		query string
	}{
		{"ShouldUseOrdinalPlaceholdersForSelectOAuth2DeviceCodeSessionByChallengeID", provider.sqlSelectOAuth2DeviceCodeSessionByChallengeID},
		{"ShouldUseOrdinalPlaceholdersForClaimOAuth2DeviceCodeSession", provider.sqlClaimOAuth2DeviceCodeSession},
		{"ShouldUseOrdinalPlaceholdersForDenyOAuth2DeviceCodeSession", provider.sqlDenyOAuth2DeviceCodeSession},
		{"ShouldUseOrdinalPlaceholdersForDecideOAuth2DeviceCodeSession", provider.sqlDecideOAuth2DeviceCodeSession},
		{"ShouldUseOrdinalPlaceholdersForUpdateOAuth2DeviceCodeSessionPolling", provider.sqlUpdateOAuth2DeviceCodeSessionPolling},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotContains(t, tc.query, "?")
			assert.Contains(t, tc.query, "$1")
		})
	}
}

func TestLoadPostgreSQLLegacyTLSConfig(t *testing.T) {
	testCases := []struct {
		name             string
		mode             string
		rootCertificate  string
		globalCACertPool *x509.CertPool
		nilTLSConfig     bool
		assert           func(t *testing.T, tlsConfig *tls.Config)
	}{
		{
			name:             "ShouldReturnNilOnDisable",
			mode:             "disable",
			globalCACertPool: x509.NewCertPool(),
			nilTLSConfig:     true,
		},
		{
			name:             "ShouldHandleNilGlobalCACertPool",
			mode:             "require",
			globalCACertPool: nil,
		},
		{
			name:             "ShouldHandleNilGlobalCACertPoolWithRootCertificate",
			mode:             "verify-ca",
			rootCertificate:  "../configuration/test_resources/crypto/ca.rsa.2048.crt",
			globalCACertPool: nil,
		},
		{
			name:             "ShouldHandleGlobalCACertPool",
			mode:             "require",
			globalCACertPool: x509.NewCertPool(),
		},
		{
			name:             "ShouldHandleGlobalCACertPoolWithRootCertificate",
			mode:             "verify-ca",
			rootCertificate:  "../configuration/test_resources/crypto/ca.rsa.2048.crt",
			globalCACertPool: x509.NewCertPool(),
		},
		{
			name:             "ShouldHandleNilAddressOnVerifyFull",
			mode:             "verify-full",
			globalCACertPool: x509.NewCertPool(),
			assert: func(t *testing.T, tlsConfig *tls.Config) {
				assert.False(t, tlsConfig.InsecureSkipVerify)
				assert.Empty(t, tlsConfig.ServerName)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := &schema.StoragePostgreSQL{
				SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
					Mode:            tc.mode,
					RootCertificate: tc.rootCertificate,
				},
			}

			var tlsConfig *tls.Config

			require.NotPanics(t, func() {
				tlsConfig = loadPostgreSQLLegacyTLSConfig(config, tc.globalCACertPool)
			})

			if tc.nilTLSConfig {
				assert.Nil(t, tlsConfig)

				return
			}

			require.NotNil(t, tlsConfig)
			assert.NotNil(t, tlsConfig.RootCAs)

			if tc.assert != nil {
				tc.assert(t, tlsConfig)
			}
		})
	}
}

func TestLoadPostgreSQLLegacyTLSConfigShouldNotMutateGlobalCACertPool(t *testing.T) {
	dataGlobal, err := os.ReadFile("../configuration/test_resources/crypto/ca.rsa.4096.crt")
	require.NoError(t, err)

	dataRoot, err := os.ReadFile("../configuration/test_resources/crypto/ca.rsa.2048.crt")
	require.NoError(t, err)

	globalCACertPool := x509.NewCertPool()
	require.True(t, globalCACertPool.AppendCertsFromPEM(dataGlobal))

	expectedGlobal := x509.NewCertPool()
	require.True(t, expectedGlobal.AppendCertsFromPEM(dataGlobal))

	expectedRootCAs := x509.NewCertPool()
	require.True(t, expectedRootCAs.AppendCertsFromPEM(dataGlobal))
	require.True(t, expectedRootCAs.AppendCertsFromPEM(dataRoot))

	config := &schema.StoragePostgreSQL{
		SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
			Mode:            "verify-ca",
			RootCertificate: "../configuration/test_resources/crypto/ca.rsa.2048.crt",
		},
	}

	tlsConfig := loadPostgreSQLLegacyTLSConfig(config, globalCACertPool)

	require.NotNil(t, tlsConfig)
	require.NotNil(t, tlsConfig.RootCAs)

	assert.True(t, tlsConfig.RootCAs.Equal(expectedRootCAs))
	assert.True(t, globalCACertPool.Equal(expectedGlobal))
	assert.False(t, globalCACertPool.Equal(tlsConfig.RootCAs))
}

func TestDSNPostgreSQLFallbacks(t *testing.T) {
	mkAddress := func(t *testing.T, raw string) *schema.AddressTCP {
		t.Helper()

		address, err := schema.NewAddress(raw)
		require.NoError(t, err)

		return &schema.AddressTCP{Address: *address}
	}

	testCases := []struct {
		name     string
		existing []*pgconn.FallbackConfig
		servers  []schema.StoragePostgreSQLServer
		assert   func(t *testing.T, dsnConfig *pgx.ConnConfig)
	}{
		{
			name:    "ShouldHandleEmptyServers",
			servers: []schema.StoragePostgreSQLServer{},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				assert.NotNil(t, dsnConfig.Fallbacks)
				assert.Empty(t, dsnConfig.Fallbacks)
			},
		},
		{
			name: "ShouldHandleSingleTCPServer",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db1.example.com:5432")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Equal(t, "db1.example.com", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[0].Port)
				assert.Nil(t, dsnConfig.Fallbacks[0].TLSConfig)
			},
		},
		{
			name: "ShouldHandleMultipleTCPServers",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db1.example.com:5432")},
				{Address: mkAddress(t, "tcp://db2.example.com:6543")},
				{Address: mkAddress(t, "tcp://db3.example.com:7654")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 3)
				assert.Equal(t, "db1.example.com", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[0].Port)
				assert.Equal(t, "db2.example.com", dsnConfig.Fallbacks[1].Host)
				assert.Equal(t, uint16(6543), dsnConfig.Fallbacks[1].Port)
				assert.Equal(t, "db3.example.com", dsnConfig.Fallbacks[2].Host)
				assert.Equal(t, uint16(7654), dsnConfig.Fallbacks[2].Port)
			},
		},
		{
			name: "ShouldHandleTCPServerWithTLS",
			servers: []schema.StoragePostgreSQLServer{
				{
					Address: mkAddress(t, "tcp://db1.example.com:5432"),
					TLS: &schema.TLS{
						MinimumVersion: schema.TLSVersion{Value: tls.VersionTLS12},
						MaximumVersion: schema.TLSVersion{Value: tls.VersionTLS13},
					},
				},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				require.NotNil(t, dsnConfig.Fallbacks[0].TLSConfig)
				assert.Equal(t, uint16(tls.VersionTLS12), dsnConfig.Fallbacks[0].TLSConfig.MinVersion)
				assert.Equal(t, uint16(tls.VersionTLS13), dsnConfig.Fallbacks[0].TLSConfig.MaxVersion)
			},
		},
		{
			name: "ShouldDefaultPortToFiveFourThreeTwoWhenZeroAndTCP",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db.example.com")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Equal(t, "db.example.com", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[0].Port)
			},
		},
		{
			name: "ShouldHandleUnixSocketServer",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "unix:///var/run/postgresql")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Equal(t, "/var/run/postgresql", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[0].Port)
			},
		},
		{
			name: "ShouldHandleUnixSocketServerWithAbsolutePort",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "unix:///tmp/.s.PGSQL.25432")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Equal(t, "/tmp", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(25432), dsnConfig.Fallbacks[0].Port)
			},
		},
		{
			name: "ShouldHandleMixedTCPAndUnixSocketServers",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db.example.com:6543")},
				{Address: mkAddress(t, "unix:///var/run/postgresql")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 2)
				assert.Equal(t, "db.example.com", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(6543), dsnConfig.Fallbacks[0].Port)
				assert.Equal(t, "/var/run/postgresql", dsnConfig.Fallbacks[1].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[1].Port)
			},
		},
		{
			name: "ShouldHandleServerWithoutTLS",
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db.example.com:5432")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Nil(t, dsnConfig.Fallbacks[0].TLSConfig)
			},
		},
		{
			name: "ShouldOverwriteExistingFallbacks",
			existing: []*pgconn.FallbackConfig{
				{Host: "old1.example.com", Port: 1111},
				{Host: "old2.example.com", Port: 2222},
			},
			servers: []schema.StoragePostgreSQLServer{
				{Address: mkAddress(t, "tcp://db.example.com:5432")},
			},
			assert: func(t *testing.T, dsnConfig *pgx.ConnConfig) {
				require.Len(t, dsnConfig.Fallbacks, 1)
				assert.Equal(t, "db.example.com", dsnConfig.Fallbacks[0].Host)
				assert.Equal(t, uint16(5432), dsnConfig.Fallbacks[0].Port)
			},
		},
	}

	t.Parallel()

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dsnConfig, err := pgx.ParseConfig("")
			require.NoError(t, err)

			if tc.existing != nil {
				dsnConfig.Fallbacks = tc.existing
			}

			config := &schema.StoragePostgreSQL{
				Servers: tc.servers,
			}

			dsnPostgreSQLFallbacks(config, x509.NewCertPool(), dsnConfig)

			tc.assert(t, dsnConfig)
		})
	}
}

func TestDSNConfigPostgreSQLHostPort(t *testing.T) {
	testCases := []struct {
		name      string
		have      string
		hexpected string
		pexpected uint16
	}{
		{
			"ShouldParseDirectoryDefaultPort",
			"unix:///tmp",
			"/tmp",
			5432,
		},
		{
			"ShouldParseURLPort",
			"unix://:255/tmp",
			"/tmp",
			255,
		},
		{
			"ShouldParseAbsolutePort",
			"unix:///tmp/.s.PGSQL.25432",
			"/tmp",
			25432,
		},
		{
			"ShouldParseAbsolutePortWithURLPort",
			"unix://:2455/tmp/.s.PGSQL.25432",
			"/tmp",
			25432,
		},
		{
			"ShouldParseAbsolutePortInvalidWithURLPort",
			"unix://:2455/tmp/.s.PGSQL.233335432",
			"/tmp/.s.PGSQL.233335432",
			2455,
		},
		{
			"ShouldParseAbsolutePortInvalid",
			"unix:///tmp/.s.PGSQL.233335432",
			"/tmp/.s.PGSQL.233335432",
			5432,
		},
	}

	t.Parallel()

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			address, err := schema.NewAddress(tc.have)
			require.NotNil(t, address)
			require.NoError(t, err)

			host, port := dsnPostgreSQLHostPort(&schema.AddressTCP{Address: *address})
			assert.Equal(t, tc.hexpected, host)
			assert.Equal(t, tc.pexpected, port)
		})
	}
}

func TestNewPostgreSQLProviderShouldRebindAllQueries(t *testing.T) {
	address, err := schema.NewAddress("tcp://localhost:5432")
	require.NoError(t, err)

	provider, err := NewPostgreSQLProvider(&schema.Configuration{
		Storage: schema.Storage{
			EncryptionKey: "testing-key-only",
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
				},
			},
		},
	}, x509.NewCertPool())

	require.NoError(t, err)
	require.NotNil(t, provider)

	value := reflect.ValueOf(provider.SQLProvider)
	typed := value.Type()

	for i := range typed.NumField() {
		field := typed.Field(i)

		if field.Type.Kind() != reflect.String || !strings.HasPrefix(field.Name, "sql") {
			continue
		}

		query := value.Field(i).String()

		assert.NotEmpty(t, query, "field %s does not have a query assigned to it", field.Name)
		assert.NotContains(t, query, "?", "field %s contains a '?' placeholder which PostgreSQL does not support, it must either be rebound via (*sqlx.DB).Rebind or assigned a PostgreSQL specific query", field.Name)
	}
}

type testPKIBundle struct {
	caCert    *x509.Certificate
	caPEM     []byte
	serverTLS tls.Certificate
	clientPEM []byte
	keyPEM    []byte
}

func newTestPKIBundle(t *testing.T, serverDNS, clientCN string, serialBase int64) testPKIBundle {
	t.Helper()

	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialBase),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("Test CA %d", serialBase)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serialBase + 1),
		Subject:      pkix.Name{CommonName: serverDNS},
		DNSNames:     []string{serverDNS},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})

	serverKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	require.NoError(t, err)

	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: serverKeyDER})

	serverTLS, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	require.NoError(t, err)

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serialBase + 2),
		Subject:      pkix.Name{CommonName: clientCN},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	require.NoError(t, err)

	clientPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})

	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	require.NoError(t, err)

	clientKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER})

	return testPKIBundle{
		caCert:    caCert,
		caPEM:     caPEM,
		serverTLS: serverTLS,
		clientPEM: clientPEM,
		keyPEM:    clientKeyPEM,
	}
}

type mockPostgreSQLTLSServer struct {
	listener net.Listener

	mu            sync.Mutex
	tlsConfig     *tls.Config
	seenClientCNs []string
	activeConns   []net.Conn
	done          chan struct{}
}

func newMockPostgreSQLTLSServer(t *testing.T, initialBundle testPKIBundle) *mockPostgreSQLTLSServer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := &mockPostgreSQLTLSServer{
		listener: ln,
		done:     make(chan struct{}),
	}

	s.SetBundle(initialBundle)

	go s.serve()

	t.Cleanup(func() {
		s.Close()
	})

	return s
}

func (s *mockPostgreSQLTLSServer) Addr() string {
	return s.listener.Addr().String()
}

func (s *mockPostgreSQLTLSServer) SetBundle(bundle testPKIBundle) {
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(bundle.caCert)

	s.mu.Lock()
	s.tlsConfig = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{bundle.serverTLS},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
	}
	s.mu.Unlock()
}

func (s *mockPostgreSQLTLSServer) SeenClientCNs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]string, len(s.seenClientCNs))
	copy(out, s.seenClientCNs)

	return out
}

func (s *mockPostgreSQLTLSServer) Close() {
	_ = s.listener.Close()

	s.mu.Lock()

	for _, c := range s.activeConns {
		_ = c.Close()
	}

	s.mu.Unlock()

	<-s.done
}

func (s *mockPostgreSQLTLSServer) serve() {
	defer close(s.done)

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}

		s.mu.Lock()
		s.activeConns = append(s.activeConns, conn)
		tlsCfg := s.tlsConfig
		s.mu.Unlock()

		go s.handleConn(conn, tlsCfg)
	}
}

func (s *mockPostgreSQLTLSServer) handleConn(rawConn net.Conn, tlsCfg *tls.Config) {
	defer rawConn.Close()

	// PostgreSQL SSLRequest: 4-byte length (8) + 4-byte code (80877103).
	var sslReq [8]byte
	if _, err := io.ReadFull(rawConn, sslReq[:]); err != nil {
		return
	}

	if binary.BigEndian.Uint32(sslReq[0:4]) != 8 || binary.BigEndian.Uint32(sslReq[4:8]) != 80877103 {
		return
	}

	if _, err := rawConn.Write([]byte{'S'}); err != nil {
		return
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		s.mu.Lock()
		s.seenClientCNs = append(s.seenClientCNs, state.PeerCertificates[0].Subject.CommonName)
		s.mu.Unlock()
	}

	// Read StartupMessage: 4-byte length (including self) followed by body.
	var lenBuf [4]byte
	if _, err := io.ReadFull(tlsConn, lenBuf[:]); err != nil {
		return
	}

	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	if msgLen < 4 || msgLen > 1024*1024 {
		return
	}

	body := make([]byte, msgLen-4)
	if _, err := io.ReadFull(tlsConn, body); err != nil {
		return
	}

	// Send AuthenticationOk ('R', len=8, 0) + ReadyForQuery ('Z', len=5, 'I').
	startupReply := []byte{
		'R', 0, 0, 0, 8, 0, 0, 0, 0,
		'Z', 0, 0, 0, 5, 'I',
	}
	if _, err := tlsConn.Write(startupReply); err != nil {
		return
	}

	// Handle simple wire messages (Query/Sync/Terminate) so PingContext succeeds on open connections.
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(tlsConn, hdr[:]); err != nil {
			return
		}

		msgType := hdr[0]
		payloadLen := binary.BigEndian.Uint32(hdr[1:5])

		if payloadLen < 4 || payloadLen > 1024*1024 {
			return
		}

		if payloadLen > 4 {
			payload := make([]byte, payloadLen-4)
			if _, err := io.ReadFull(tlsConn, payload); err != nil {
				return
			}
		}

		switch msgType {
		case 'Q':
			// EmptyQueryResponse + ReadyForQuery.
			if _, err := tlsConn.Write([]byte{'I', 0, 0, 0, 4, 'Z', 0, 0, 0, 5, 'I'}); err != nil {
				return
			}
		case 'S':
			// Sync -> ReadyForQuery.
			if _, err := tlsConn.Write([]byte{'Z', 0, 0, 0, 5, 'I'}); err != nil {
				return
			}
		case 'X':
			return
		}
	}
}

func TestNewPostgreSQLBeforeConnectFunc(t *testing.T) {
	address, err := schema.NewAddress("tcp://postgres.example.com:5432")
	require.NoError(t, err)

	fallbackAddr, err := schema.NewAddress("tcp://postgres2.example.com:5432")
	require.NoError(t, err)

	assert.Nil(t, newPostgreSQLBeforeConnectFunc(nil))
	assert.Nil(t, newPostgreSQLBeforeConnectFunc(&schema.Configuration{
		Storage: schema.Storage{
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
					TLS:     &schema.TLS{},
				},
			},
		},
	}))

	caDir := t.TempDir()
	assert.Nil(t, newPostgreSQLBeforeConnectFunc(&schema.Configuration{
		CertificatesDirectory: caDir,
		Storage: schema.Storage{
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
				},
				SSL: &schema.StoragePostgreSQLSSL{ //nolint:staticcheck
					Mode: "require",
				},
			},
		},
	}))

	pki1 := newTestPKIBundle(t, "postgres.example.com", "client-1", 100)
	pki2 := newTestPKIBundle(t, "postgres.example.com", "client-2", 200)

	caFile := filepath.Join(caDir, "ca.crt")
	require.NoError(t, os.WriteFile(caFile, pki1.caPEM, 0600))

	cfg := &schema.Configuration{
		CertificatesDirectory: caDir,
		Storage: schema.Storage{
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address: &schema.AddressTCP{Address: *address},
					TLS: &schema.TLS{
						ServerName: "postgres.example.com",
					},
				},
				Servers: []schema.StoragePostgreSQLServer{
					{
						Address: &schema.AddressTCP{Address: *fallbackAddr},
						TLS: &schema.TLS{
							ServerName: "postgres2.example.com",
						},
					},
				},
			},
		},
	}

	beforeConnect := newPostgreSQLBeforeConnectFunc(cfg)
	require.NotNil(t, beforeConnect)

	baseCfg := connConfigPostgreSQL(cfg.Storage.PostgreSQL, x509.NewCertPool())
	origFallback := baseCfg.Fallbacks[0]

	conn1 := *baseCfg
	require.NoError(t, beforeConnect(context.Background(), &conn1))
	require.NotNil(t, conn1.TLSConfig)
	require.Len(t, conn1.Fallbacks, 1)
	assert.NotSame(t, origFallback, conn1.Fallbacks[0])
	assert.NotEqual(t, baseCfg.TLSConfig.RootCAs, conn1.TLSConfig.RootCAs)

	// Rotate CA file on disk and ensure a subsequent BeforeConnect sees a different RootCAs pool.
	require.NoError(t, os.WriteFile(caFile, pki2.caPEM, 0600))

	conn2 := *baseCfg
	require.NoError(t, beforeConnect(context.Background(), &conn2))
	require.NotNil(t, conn2.TLSConfig)
	assert.False(t, conn1.TLSConfig.RootCAs.Equal(conn2.TLSConfig.RootCAs))
	assert.False(t, conn1.Fallbacks[0].TLSConfig.RootCAs.Equal(conn2.Fallbacks[0].TLSConfig.RootCAs))

	// Invalid certificate in directory must cause BeforeConnect to fail rather than fall back.
	require.NoError(t, os.WriteFile(caFile, []byte("not-a-valid-pem"), 0600))

	conn3 := *baseCfg
	err = beforeConnect(context.Background(), &conn3)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to reload certificates from directory")
}

func TestPostgreSQLProviderReloadsTLSCertificatesFromDisk(t *testing.T) {
	pki1 := newTestPKIBundle(t, "postgres.example.com", "authelia-client-1", 1000)
	pki2 := newTestPKIBundle(t, "postgres.example.com", "authelia-client-2", 2000)

	server := newMockPostgreSQLTLSServer(t, pki1)

	caDir := t.TempDir()
	caPath := filepath.Join(caDir, "ca.crt")
	require.NoError(t, os.WriteFile(caPath, pki1.caPEM, 0600))

	certDir := t.TempDir()
	clientCertPath := filepath.Join(certDir, "client.crt")
	clientKeyPath := filepath.Join(certDir, "client.key")
	require.NoError(t, os.WriteFile(clientCertPath, pki1.clientPEM, 0600))
	require.NoError(t, os.WriteFile(clientKeyPath, pki1.keyPEM, 0600))

	address, err := schema.NewAddress("tcp://" + server.Addr())
	require.NoError(t, err)

	initialPool := x509.NewCertPool()
	require.True(t, initialPool.AppendCertsFromPEM(pki1.caPEM))

	provider, err := NewPostgreSQLProvider(&schema.Configuration{
		CertificatesDirectory: caDir,
		Storage: schema.Storage{
			EncryptionKey: "testing-key-only-for-postgres-tls-reload",
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address:  &schema.AddressTCP{Address: *address},
					Database: "authelia",
					Username: "authelia",
					Timeout:  5 * time.Second,
					TLS: &schema.TLS{
						ServerName:           "postgres.example.com",
						MinimumVersion:       schema.TLSVersion{Value: tls.VersionTLS12},
						MaximumVersion:       schema.TLSVersion{Value: tls.VersionTLS13},
						CertificateChainPath: clientCertPath,
						PrivateKeyPath:       clientKeyPath,
					},
				},
				Schema: "public",
			},
		},
	}, initialPool)
	require.NoError(t, err)
	require.NotNil(t, provider)

	defer func() {
		_ = provider.Close()
	}()

	sqlDB := provider.db.(*SQLXWrapDB).DB.DB

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Open connection 1 using PKI 1 and keep it checked out so it stays open across rotation.
	conn1, err := sqlDB.Conn(ctx)
	require.NoError(t, err)
	defer conn1.Close()

	require.NoError(t, conn1.PingContext(ctx))
	require.Equal(t, []string{"authelia-client-1"}, server.SeenClientCNs())

	// Rotate CA, server cert, and client cert/key to PKI 2 without restarting the provider.
	server.SetBundle(pki2)
	require.NoError(t, os.WriteFile(caPath, pki2.caPEM, 0600))
	require.NoError(t, os.WriteFile(clientCertPath, pki2.clientPEM, 0600))
	require.NoError(t, os.WriteFile(clientKeyPath, pki2.keyPEM, 0600))

	// Existing open connection must remain usable.
	require.NoError(t, conn1.PingContext(ctx))

	// Opening a second connection while conn1 is still checked out must dial a new connection with PKI 2.
	conn2, err := sqlDB.Conn(ctx)
	require.NoError(t, err)
	defer conn2.Close()

	require.NoError(t, conn2.PingContext(ctx))
	require.Equal(t, []string{"authelia-client-1", "authelia-client-2"}, server.SeenClientCNs())

	// Mismatched client cert/key on disk must fail new connections rather than reusing stale certs.
	require.NoError(t, os.WriteFile(clientKeyPath, pki1.keyPEM, 0600))

	conn3, err := sqlDB.Conn(ctx)
	require.Error(t, err)
	assert.Nil(t, conn3)
	assert.Contains(t, err.Error(), "failed to load client certificate")

	// Restore valid client key, then corrupt CA file in certificates_directory -> new connection must fail.
	require.NoError(t, os.WriteFile(clientKeyPath, pki2.keyPEM, 0600))
	require.NoError(t, os.WriteFile(caPath, []byte("invalid-ca-pem"), 0600))

	conn4, err := sqlDB.Conn(ctx)
	require.Error(t, err)
	assert.Nil(t, conn4)
	assert.Contains(t, err.Error(), "failed to reload certificates from directory")
}

func TestPostgreSQLProviderReloadsFallbackServerTLSCertificatesFromDisk(t *testing.T) {
	pki1 := newTestPKIBundle(t, "postgres-fallback.example.com", "fallback-client-1", 3000)
	pki2 := newTestPKIBundle(t, "postgres-fallback.example.com", "fallback-client-2", 4000)

	// Closed listener gives an immediately unreachable primary address so pgx falls back to server #1.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	primaryAddrStr := closedLn.Addr().String()
	require.NoError(t, closedLn.Close())

	fallbackServer := newMockPostgreSQLTLSServer(t, pki1)

	caDir := t.TempDir()
	caPath := filepath.Join(caDir, "ca.crt")
	require.NoError(t, os.WriteFile(caPath, pki1.caPEM, 0600))

	certDir := t.TempDir()
	clientCertPath := filepath.Join(certDir, "client.crt")
	clientKeyPath := filepath.Join(certDir, "client.key")
	require.NoError(t, os.WriteFile(clientCertPath, pki1.clientPEM, 0600))
	require.NoError(t, os.WriteFile(clientKeyPath, pki1.keyPEM, 0600))

	primaryAddr, err := schema.NewAddress("tcp://" + primaryAddrStr)
	require.NoError(t, err)

	fallbackAddr, err := schema.NewAddress("tcp://" + fallbackServer.Addr())
	require.NoError(t, err)

	provider, err := NewPostgreSQLProvider(&schema.Configuration{
		CertificatesDirectory: caDir,
		Storage: schema.Storage{
			EncryptionKey: "testing-key-only-for-postgres-fallback-tls-reload",
			PostgreSQL: &schema.StoragePostgreSQL{
				StorageSQL: schema.StorageSQL{
					Address:  &schema.AddressTCP{Address: *primaryAddr},
					Database: "authelia",
					Username: "authelia",
					Timeout:  5 * time.Second,
				},
				Servers: []schema.StoragePostgreSQLServer{
					{
						Address: &schema.AddressTCP{Address: *fallbackAddr},
						TLS: &schema.TLS{
							ServerName:           "postgres-fallback.example.com",
							MinimumVersion:       schema.TLSVersion{Value: tls.VersionTLS12},
							MaximumVersion:       schema.TLSVersion{Value: tls.VersionTLS13},
							CertificateChainPath: clientCertPath,
							PrivateKeyPath:       clientKeyPath,
						},
					},
				},
				Schema: "public",
			},
		},
	}, x509.NewCertPool())
	require.NoError(t, err)
	require.NotNil(t, provider)

	defer func() {
		_ = provider.Close()
	}()

	sqlDB := provider.db.(*SQLXWrapDB).DB.DB

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn1, err := sqlDB.Conn(ctx)
	require.NoError(t, err)
	defer conn1.Close()

	require.NoError(t, conn1.PingContext(ctx))
	require.Equal(t, []string{"fallback-client-1"}, fallbackServer.SeenClientCNs())

	// Rotate CA, fallback server cert, and client cert/key to PKI 2.
	fallbackServer.SetBundle(pki2)
	require.NoError(t, os.WriteFile(caPath, pki2.caPEM, 0600))
	require.NoError(t, os.WriteFile(clientCertPath, pki2.clientPEM, 0600))
	require.NoError(t, os.WriteFile(clientKeyPath, pki2.keyPEM, 0600))

	conn2, err := sqlDB.Conn(ctx)
	require.NoError(t, err)
	defer conn2.Close()

	require.NoError(t, conn2.PingContext(ctx))
	require.Equal(t, []string{"fallback-client-1", "fallback-client-2"}, fallbackServer.SeenClientCNs())
}
