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

func TestClientSecretEncryption(t *testing.T) {
	interop.SkipShort(t)

	for _, tc := range []struct {
		alg rp.KeyManagementAlg
		enc rp.ContentEncryptionAlg
	}{
		{algA128KW, encA128CBCHS256},
		{algA192KW, encA192CBCHS384},
		{algA256KW, encA256CBCHS512},
		{algA128GCMKW, encA128GCM},
		{algA192GCMKW, encA192GCM},
		{algA256GCMKW, encA256GCM},
		{algDirect, encA128GCM},
		{algDirect, encA192GCM},
		{algDirect, encA256GCM},
		{algDirect, encA128CBCHS256},
		{algDirect, encA192CBCHS384},
		{algDirect, encA256CBCHS512},
	} {
		t.Run("ShouldSignInAndRefreshWith_"+string(tc.alg)+"_"+string(tc.enc), func(t *testing.T) {
			secret := interop.RandomSecret(t) + interop.RandomSecret(t)
			encryption := newSecretEncryption(t, secret, tc.alg, tc.enc)
			p := newSecretEncryptionProvider(t, secret, encryption)

			client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
				config.IDTokenEncryption = encryption
				config.UserInfoSigningAlg, config.UserInfoEncryption = algRS256, encryption
			})

			result := login(t, p, client)

			arrived, ok := jsonBody(t, p.received(pathToken)[0])[paramIDToken].(string)
			require.True(t, ok)
			assert.Equal(t, string(tc.alg), jwtPart(t, arrived, 0)["alg"])
			assert.Equal(t, string(tc.enc), jwtPart(t, arrived, 0)["enc"])

			info, err := client.UserInfo(t.Context(), result)
			require.NoError(t, err)
			assert.Equal(t, subject, info.Claims.Subject())
			assert.Equal(t, string(tc.alg), jwtPart(t, string(p.received(pathUserInfo)[0].response), 0)["alg"])

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			assert.Equal(t, subject, refreshed.IDToken.Claims.Subject())
		})
	}

	t.Run("ShouldSignAndEncryptWithTheSecret", func(t *testing.T) {
		secret := interop.RandomSecret(t) + interop.RandomSecret(t)
		encryption := newSecretEncryption(t, secret, algA256KW, encA256GCM)

		registration := secretEncryptionRegistration(secret, encryption)
		registration.IDTokenSignedResponseAlg = algHS256

		p := newSecurityProvider(t, registration)
		p.metadata[metadataIDTokenSigningAlgValuesSupported] = []string{algHS256}

		result := login(t, p, newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, algHS256), func(config *rp.Config) {
			config.IDTokenEncryption = encryption
		}))
		assert.Equal(t, algHS256, jwtPart(t, result.IDToken.Raw, 0)["alg"])
	})

	t.Run("ShouldRefuseAnotherSecret", func(t *testing.T) {
		secret := interop.RandomSecret(t)
		p := newSecretEncryptionProvider(t, secret, newSecretEncryption(t, secret, algA256KW, encA256GCM))
		client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
			config.IDTokenEncryption = newSecretEncryption(t, interop.RandomSecret(t), algA256KW, encA256GCM)
		})

		state, mode, parameters := authorize(t, p, client)

		_, err := client.Callback(t.Context(), state, mode, parameters)
		require.ErrorIs(t, err, rp.ErrDecryptionFailed)
	})

	t.Run("ShouldDecryptASignedResponse", func(t *testing.T) {
		secret := interop.RandomSecret(t)
		encryption := newSecretEncryption(t, secret, algA256KW, encA256GCM)

		registration := newRegistration(secret, methodClientSecretBasic)
		registration.AuthorizationSignedResponseAlg = algRS256
		registration.AuthorizationEncryptedResponseAlg = string(encryption.Alg)
		registration.AuthorizationEncryptedResponseEnc = string(encryption.Enc)

		p := newSecurityProvider(t, registration)
		p.metadata[metadataResponseModesSupported] = []string{string(rp.ResponseModeQueryJWT)}
		p.metadata[metadataAuthorizationSigningAlgValuesSupported] = []string{algRS256}

		client := newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
			config.ResponseMode, config.AuthorizationEncryption = rp.ResponseModeQueryJWT, encryption
		})

		state, mode, parameters := authorize(t, p, client)
		assert.Equal(t, algA256KW, jwtPart(t, parameters.Get(paramResponse), 0)["alg"])

		result, err := client.Callback(t.Context(), state, mode, parameters)
		require.NoError(t, err)
		requireSignedIn(t, result)
	})

	for _, alg := range []rp.KeyManagementAlg{algA256KW, algA256GCMKW, algDirect} {
		testCases := []struct {
			name    string
			options []rp.AuthorizeOption
		}{{name: "ByValue", options: nil}, {name: "Pushed", options: []rp.AuthorizeOption{rp.WithPAR()}}}

		for _, tc := range testCases {
			t.Run("ShouldEncryptARequestObject_"+string(alg)+"_"+tc.name, func(t *testing.T) {
				secret := interop.RandomSecret(t)
				encryption := newSecretEncryption(t, secret, alg, encA256GCM)

				key := newECKey(t)
				registration := newRegistration(secret, methodClientSecretBasic)
				registration.JSONWebKeys = signingKeys(key.Public())
				registration.RequestObjectSigningAlg = algES256
				registration.RequestObjectEncryptionAlg, registration.RequestObjectEncryptionEnc = string(encryption.Alg), string(encryption.Enc)

				p := newSecurityProvider(t, registration)
				p.config.RequestObjectEncryptionAlgValues = []string{string(alg)}
				p.config.RequireSignedRequestObject = true

				client := newClient(t, p, rp.ClientSecretBasic(secret), withRequestObjects(t, key, rp.WithRequestEncryption(encryption)))
				requireSignedIn(t, login(t, p, client, tc.options...))
			})
		}
	}

	t.Run("ShouldEndTheSession", func(t *testing.T) {
		secret := interop.RandomSecret(t)
		encryption := newSecretEncryption(t, secret, algA256KW, encA256GCM)
		p := newProvider(t, secretEncryptionRegistration(secret, encryption))
		a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret), func(config *rp.Config) {
			config.IDTokenEncryption = encryption
		}), applicationOptions{})

		leaving := a.signIn(t, p)
		require.Len(t, a.sessions.IDs(), 1)

		logoutAtProvider(t, a, leaving)

		token := requireDeliveries(t, a, http.StatusOK)
		assert.Equal(t, algA256KW, jwtPart(t, token, 0)["alg"])
		assert.Empty(t, a.sessions.IDs())
	})
}

func newSecretEncryption(t *testing.T, secret string, alg rp.KeyManagementAlg, enc rp.ContentEncryptionAlg) rp.Encryption {
	t.Helper()

	encryption, err := rp.NewClientSecretEncryption(secret, alg, enc)
	require.NoError(t, err)

	return encryption
}

func newSecretEncryptionProvider(t *testing.T, secret string, encryption rp.Encryption) *testProvider {
	t.Helper()

	return newSecurityProvider(t, secretEncryptionRegistration(secret, encryption))
}

func secretEncryptionRegistration(secret string, encryption rp.Encryption) *registration {
	client := newRegistration(secret, methodClientSecretBasic)
	client.IDTokenSignedResponseAlg, client.UserinfoSignedResponseAlg = algRS256, algRS256
	client.IDTokenEncryptedResponseAlg, client.IDTokenEncryptedResponseEnc = string(encryption.Alg), string(encryption.Enc)
	client.UserinfoEncryptedResponseAlg, client.UserinfoEncryptedResponseEnc = string(encryption.Alg), string(encryption.Enc)

	return client
}
