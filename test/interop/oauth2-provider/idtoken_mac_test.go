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

func TestIDTokenMAC(t *testing.T) {
	interop.SkipShort(t)

	for _, alg := range []string{algHS256, algHS384, algHS512} {
		t.Run("ShouldSignInAndRefreshWith"+alg, func(t *testing.T) {
			p, secret := newMACProvider(t, alg, "")
			client := newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, alg))

			result := login(t, p, client)
			assert.Equal(t, alg, jwtPart(t, result.IDToken.Raw, 0)["alg"])

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)
			assert.Equal(t, subject, refreshed.IDToken.Claims.Subject())
		})
	}

	t.Run("ShouldSignInWithTheHybridFlow", func(t *testing.T) {
		p, secret := newMACProvider(t, algHS256, string(rp.HybridCodeIDTokenToken))

		login(t, p, newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, algHS256)), rp.WithHybridFlow(rp.HybridCodeIDTokenToken))
	})

	t.Run("ShouldSignInWithAnEncryptedToken", func(t *testing.T) {
		secret := interop.RandomSecret(t)

		registration, encrypted, _ := encryptedRegistration(t, secret)
		registration.IDTokenSignedResponseAlg = algHS256

		p := newProvider(t, registration)
		p.advertiseEncryption()
		p.metadata[metadataIDTokenSigningAlgValuesSupported] = []string{algHS256}

		result := login(t, p, newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, algHS256), encrypted))
		assert.Equal(t, algHS256, jwtPart(t, result.IDToken.Raw, 0)["alg"])
	})

	t.Run("ShouldRefuseWithoutTheSetting", func(t *testing.T) {
		p, secret := newMACProvider(t, algHS256, "")
		client := newClient(t, p, rp.ClientSecretBasic(secret))

		state, mode, parameters := authorize(t, p, client)

		_, err := client.Callback(t.Context(), state, mode, parameters)
		require.ErrorIs(t, err, rp.ErrSignatureInvalid)
	})

	t.Run("ShouldRefuseAKeyOfTheServer", func(t *testing.T) {
		p, secret := newMACProvider(t, algRS256, "")
		client := newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, algHS256))

		state, mode, parameters := authorize(t, p, client)

		_, err := client.Callback(t.Context(), state, mode, parameters)
		require.ErrorIs(t, err, rp.ErrSignatureInvalid)
	})

	t.Run("ShouldEndTheSession", func(t *testing.T) {
		p, secret := newMACProvider(t, algHS256, "")
		a := newApplication(t, p, newClient(t, p, rp.ClientSecretBasic(secret), withMAC(t, secret, algHS256)), applicationOptions{})

		leaving := a.signIn(t, p)
		require.Len(t, a.sessions.IDs(), 1)

		logoutAtProvider(t, a, leaving)

		token := requireDeliveries(t, a, http.StatusOK)
		assert.Equal(t, algHS256, jwtPart(t, token, 0)["alg"])
		assert.Empty(t, a.sessions.IDs())
	})
}

func newMACProvider(t *testing.T, alg, responseType string) (*testProvider, string) {
	t.Helper()

	secret := interop.RandomSecret(t) + interop.RandomSecret(t)

	registration := newRegistration(secret, methodClientSecretBasic)
	registration.IDTokenSignedResponseAlg = alg

	if responseType != "" {
		registration.ResponseTypes = []string{responseType}
		registration.GrantTypes = append(registration.GrantTypes, grantTypeImplicit)
	}

	p := newProvider(t, registration)
	p.metadata[metadataIDTokenSigningAlgValuesSupported] = []string{algRS256, algHS256, algHS384, algHS512}

	return p, secret
}

func withMAC(t *testing.T, secret, alg string) func(*rp.Config) {
	t.Helper()

	mac, err := rp.NewIDTokenMAC(secret, rp.SigningAlg(alg))
	require.NoError(t, err)

	return func(config *rp.Config) { config.IDTokenMAC = mac }
}
