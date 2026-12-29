// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestRegistration(t *testing.T) {
	interop.SkipShort(t)

	key := newECKey(t)

	assertion, err := rp.PrivateKeyJWT(key, rp.SigningAlgES256, clientSigningKeyID)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		metadata rp.ClientMetadata
		config   rp.Config
		expected string
		alg      string
	}{
		{name: "ShouldUseASecret", expected: methodClientSecretBasic},
		{name: "ShouldUseASecretInTheBody", metadata: rp.ClientMetadata{TokenEndpointAuthMethod: methodClientSecretPost}, expected: methodClientSecretPost},
		{name: "ShouldUseASecretForAnAssertion", metadata: rp.ClientMetadata{TokenEndpointAuthMethod: methodClientSecretJWT, TokenEndpointAuthSigningAlg: rp.SigningAlgHS256}, expected: paramClientAssertion, alg: algHS256},
		{name: "ShouldUseNoSecret", metadata: rp.ClientMetadata{TokenEndpointAuthMethod: methodNone}, expected: methodNone},
		{
			name: "ShouldUseAKey",
			metadata: rp.ClientMetadata{
				TokenEndpointAuthMethod: methodPrivateKeyJWT, TokenEndpointAuthSigningAlg: rp.SigningAlgES256, JWKS: interop.KeySet(interop.Key(key.Public(), clientSigningKeyID, algES256, "sig")),
			},
			config:   rp.Config{Auth: assertion},
			expected: paramClientAssertion,
			alg:      algES256,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, token := newRegistrationProvider(t)

			tc.metadata.ClientName = "App"
			tc.metadata.RedirectURIs = []string{redirectURI}
			tc.metadata.GrantTypes = []string{grantTypeAuthorizationCode, grantTypeRefreshToken}
			tc.metadata.ResponseTypes = []string{responseTypeCode}
			tc.metadata.Scope = scopeOpenID + " " + scopeOfflineAccess
			tc.metadata.IDTokenSignedResponseAlg = rp.SigningAlgRS256

			registration, err := rp.Register(t.Context(), registrationConfig(p), tc.metadata, rp.WithInitialAccessToken(token))
			require.NoError(t, err)

			assert.Empty(t, registration.Replaced)
			assert.Equal(t, "App", registration.Metadata.ClientName)
			assert.Contains(t, registration.RegistrationClientURI, registration.ClientID)
			assert.NotEmpty(t, registration.RegistrationAccessToken)
			assert.False(t, registration.ClientIDIssuedAt.IsZero())
			assert.True(t, registration.ClientSecretExpiresAt.IsZero())

			tc.config.Scopes, tc.config.HTTPClient = []string{scopeOpenID, scopeOfflineAccess}, p.server.Client()

			config, err := registration.Apply(tc.config)
			require.NoError(t, err)

			client, err := rp.NewClient(config)
			require.NoError(t, err)

			_, err = client.Refresh(t.Context(), login(t, p, client))
			require.NoError(t, err)

			requests := p.received(pathToken)
			actual := requests[len(requests)-1]
			assert.Equal(t, []string{tc.expected}, actual.authentication())
			assert.Equal(t, tc.alg, actual.assertionAlg(t))
		})
	}
}

func TestRegistrationShouldHaveEveryAlgorithm(t *testing.T) {
	interop.SkipShort(t)

	const alg, enc = rp.KeyManagementAlgECDHESA256KW, rp.ContentEncryptionAlgA256GCM

	p, token := newRegistrationProvider(t)

	registration, err := rp.Register(t.Context(), registrationConfig(p), rp.ClientMetadata{
		RedirectURIs:             []string{redirectURI},
		JWKS:                     interop.KeySet(interop.Key(newECKey(t).Public(), "encryption", string(alg), "enc")),
		IDTokenSignedResponseAlg: rp.SigningAlgRS256, IDTokenEncryptedResponseAlg: alg, IDTokenEncryptedResponseEnc: enc,
		AuthorizationSignedResponseAlg: rp.SigningAlgRS256, AuthorizationEncryptedResponseAlg: alg, AuthorizationEncryptedResponseEnc: enc,
		UserInfoSignedResponseAlg: rp.SigningAlgRS256, UserInfoEncryptedResponseAlg: alg, UserInfoEncryptedResponseEnc: enc,
		IntrospectionSignedResponseAlg: rp.SigningAlgRS256, IntrospectionEncryptedResponseAlg: alg, IntrospectionEncryptedResponseEnc: enc,
	}, rp.WithInitialAccessToken(token))
	require.NoError(t, err)
	assert.Empty(t, registration.Replaced)

	config, err := registration.Apply(rp.Config{})
	require.NoError(t, err)

	encryption := rp.Encryption{Alg: alg, Enc: enc}
	assert.Equal(t, []rp.Encryption{encryption, encryption, encryption, encryption}, []rp.Encryption{config.IDTokenEncryption, config.AuthorizationEncryption, config.UserInfoEncryption, config.IntrospectionEncryption})
	assert.Equal(t, []rp.SigningAlg{rp.SigningAlgRS256, rp.SigningAlgRS256, rp.SigningAlgRS256, rp.SigningAlgRS256}, []rp.SigningAlg{config.IDTokenSigningAlg, config.AuthorizationSigningAlg, config.UserInfoSigningAlg, config.IntrospectionSigningAlg})
}

func TestRegistrationShouldReturnTheErrorOfTheServer(t *testing.T) {
	interop.SkipShort(t)

	p, token := newRegistrationProvider(t)

	testCases := []struct {
		name     string
		metadata rp.ClientMetadata
		opts     []rp.RegisterOption
		status   int
		code     string
	}{
		{name: "ShouldRefuseNoToken", status: http.StatusUnauthorized},
		{name: "ShouldRefuseAnotherToken", opts: []rp.RegisterOption{rp.WithInitialAccessToken("other")}, status: http.StatusUnauthorized, code: "invalid_token"},
		{
			name: "ShouldRefuseInvalidMetadata", metadata: rp.ClientMetadata{SubjectType: "other"}, opts: []rp.RegisterOption{rp.WithInitialAccessToken(token)},
			status: http.StatusBadRequest, code: "invalid_client_metadata",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.metadata.RedirectURIs = []string{redirectURI}

			_, err := rp.Register(t.Context(), registrationConfig(p), tc.metadata, tc.opts...)

			serverError := &rp.ServerError{}
			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, tc.status, serverError.StatusCode)
			assert.Equal(t, tc.code, serverError.Code)
		})
	}
}

func registrationConfig(p *testProvider) rp.RegistrationConfig {
	return rp.RegistrationConfig{Issuer: p.server.URL, HTTPClient: p.server.Client()}
}

func newRegistrationProvider(t *testing.T) (*testProvider, string) {
	t.Helper()

	secret := interop.RandomSecret(t)
	owner := newRegistration(secret, methodClientSecretBasic)
	owner.Scopes = append(owner.Scopes, registrationScope)

	p := newProvider(t, owner)
	owner.Resource = []string{p.server.URL + pathRegister}
	p.metadata[metadataRegistrationEndpoint] = p.server.URL + pathRegister

	client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) { config.Scopes = append(config.Scopes, registrationScope) })

	return p, login(t, p, client, rp.WithResources(p.server.URL+pathRegister)).Token.AccessToken
}
