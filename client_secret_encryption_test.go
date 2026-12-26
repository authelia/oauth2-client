// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestNewClientSecretEncryption(t *testing.T) {
	for _, tc := range newSecretEncryptionCases(t) {
		t.Run("ShouldAccept_"+string(tc.alg)+"_"+string(tc.enc), func(t *testing.T) {
			encryption, err := NewClientSecretEncryption(testAuthSecret[:len(tc.key)], tc.alg, tc.enc)
			require.NoError(t, err)
			assert.Equal(t, tc.alg, encryption.Alg)
			assert.Equal(t, tc.enc, encryption.Enc)
			assert.NotContains(t, fmt.Sprintf("%v %+v %#v", encryption, encryption, Config{IDTokenEncryption: encryption}), testAuthSecret[:len(tc.key)])

			_, err = NewClientSecretEncryption(testAuthSecret[:len(tc.key)-1], tc.alg, tc.enc)
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.ErrorContains(t, err, fmt.Sprintf("%d bytes", len(tc.key)))
			assert.NotContains(t, err.Error(), testAuthSecret[:len(tc.key)-1])
		})
	}

	t.Run("ShouldDefaultTheContentEncryption", func(t *testing.T) {
		encryption, err := NewClientSecretEncryption(testAuthSecret, algA256KW, "")
		require.NoError(t, err)
		assert.Equal(t, ContentEncryptionAlg(encA128CBCHS256), encryption.Enc)
	})

	testCases := []struct {
		name string
		alg  KeyManagementAlg
		enc  ContentEncryptionAlg
	}{
		{"ShouldRefuseAKeyOfTheClient", algECDHES, encA256GCM},
		{"ShouldRefuseHPKE", KeyManagementAlgHPKE0, ""},
		{"ShouldRefuseAPassword", "PBES2-HS256+A128KW", encA256GCM},
		{"ShouldRefuseNoAlgorithm", "", encA256GCM},
		{"ShouldRefuseAnUnknownContentEncryption", algA256KW, "A64GCM"},
		{"ShouldRefuseAnUnknownContentEncryptionOfDirect", algDirect, "A64GCM"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encryption, err := NewClientSecretEncryption(testAuthSecret, tc.alg, tc.enc)
			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Zero(t, encryption)
		})
	}
}

func TestClientSecretEncryptionConfig(t *testing.T) {
	secret := newSecretEncryption(t, algA256KW, encA256GCM)

	changedAlg, changedEnc := secret, secret
	changedAlg.Alg = algECDHES
	changedEnc.Enc = encA128GCM

	requests := newTestRequestObjects(t, WithRequestEncryption(secret))

	testCases := []struct {
		name    string
		modify  func(*Config)
		message string
	}{
		{name: "ShouldEncryptIDTokens", modify: func(c *Config) { c.IDTokenEncryption = secret }},
		{name: "ShouldEncryptAuthorizationResponses", modify: func(c *Config) { c.AuthorizationEncryption = secret }},
		{name: "ShouldEncryptUserInfo", modify: func(c *Config) { c.UserInfoEncryption, c.UserInfoSigningAlg = secret, algRS256 }},
		{name: "ShouldEncryptRequestObjects", modify: func(c *Config) { c.RequestObjects = requests }},
		{name: "ShouldNotEncryptIntrospection", modify: func(c *Config) { c.IntrospectionEncryption, c.IntrospectionSigningAlg = secret, algRS256 }, message: "RFC 9701"},
		{name: "ShouldRefuseUserInfoWhichIsNotSigned", modify: func(c *Config) { c.UserInfoEncryption = secret }, message: "signing algorithm"},
		{name: "ShouldRefuseAPublicClient", modify: func(c *Config) { c.IDTokenEncryption, c.Auth = secret, NoClientSecret() }, message: "public client"},
		{name: "ShouldRefuseRequestObjectsOfAPublicClient", modify: func(c *Config) { c.RequestObjects, c.Auth = requests, NoClientSecret() }, message: "public client"},
		{name: "ShouldRefuseAnotherAlg", modify: func(c *Config) { c.IDTokenEncryption = changedAlg }, message: "changed"},
		{name: "ShouldRefuseAnotherEnc", modify: func(c *Config) { c.IDTokenEncryption = changedEnc }, message: "changed"},
		{name: "ShouldSayWhatAcceptsTheAlgorithm", modify: func(c *Config) { c.IDTokenEncryption = Encryption{Alg: algA256KW, Enc: encA256GCM} }, message: "NewClientSecretEncryption"},
		{name: "ShouldSayWhatAcceptsDirect", modify: func(c *Config) { c.IDTokenEncryption = Encryption{Alg: algDirect} }, message: "NewClientSecretEncryption"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := newTestProvider(t).config()
			config.Auth = ClientSecretBasic(testAuthSecret)
			tc.modify(&config)

			_, err := NewClient(config)
			if tc.message == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.ErrorContains(t, err, tc.message)
		})
	}

	t.Run("ShouldRefuseChangedAlgorithmsOfRequestObjects", func(t *testing.T) {
		_, err := NewRequestObjects(newTestKeys(t).ecdsa, algES256, "kid", WithRequestEncryption(changedEnc))
		require.ErrorIs(t, err, ErrConfigInvalid)
	})
}

func TestClientSecretEncryptedIDToken(t *testing.T) {
	keys := newTestKeys(t)
	signed := signIDToken(t, keys.rsa, algRS256, testClaims(nil))
	options := IDTokenOptions{Nonce: testNonce}

	for _, tc := range newSecretEncryptionCases(t) {
		t.Run("ShouldDecrypt_"+string(tc.alg)+"_"+string(tc.enc), func(t *testing.T) {
			client := newIDTokenClient(t, keys, withSecretEncryption(t, tc.alg, tc.enc))

			for _, kid := range []string{"", "any"} {
				token, err := client.ValidateIDToken(t.Context(), encryptTo(t, string(tc.alg), string(tc.enc), tc.key, kid, signed), options)
				require.NoError(t, err)
				assert.Equal(t, signed, token.Raw)
			}

			other := []byte(strings.Repeat("x", len(tc.key)))
			_, err := client.ValidateIDToken(t.Context(), encryptTo(t, string(tc.alg), string(tc.enc), other, "", signed), options)
			require.ErrorIs(t, err, ErrDecryptionFailed)
		})
	}

	key := testSecretKey(t, testSecretSHA256)

	testCases := []struct {
		name string
		raw  string
		err  error
	}{
		{"ShouldRefuseAPlainToken", signed, ErrDecryptionFailed},
		{"ShouldRefuseAnotherAlg", encryptTo(t, algA256GCMKW, encA256GCM, key, "", signed), ErrDecryptionFailed},
		{"ShouldRefuseAnotherEnc", encryptTo(t, algA256KW, encA128GCM, key, "", signed), ErrDecryptionFailed},
		{"ShouldRefuseDirect", encryptTo(t, algDirect, encA256GCM, key, "", signed), ErrDecryptionFailed},
		{"ShouldRefuseAnUnsignedToken", encryptTo(t, algA256KW, encA256GCM, key, "", unsigned(t, testClaims(nil))), ErrSignatureInvalid},
		{"ShouldRefuseWhatIsNotAToken", encryptTo(t, algA256KW, encA256GCM, key, "", "{}"), ErrSignatureInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newIDTokenClient(t, keys, withSecretEncryption(t, algA256KW, encA256GCM)).ValidateIDToken(t.Context(), tc.raw, options)
			require.ErrorIs(t, err, tc.err)
			assert.NotContains(t, err.Error(), testAuthSecret)
		})
	}

	t.Run("ShouldAcceptASignatureOfTheSecret", func(t *testing.T) {
		client := newIDTokenClient(t, keys, func(c *Config) {
			withMAC(t, algHS256)(c)
			withSecretEncryption(t, algA256KW, encA256GCM)(c)
		})
		inside := signIDToken(t, []byte(testAuthSecret), algHS256, testClaims(nil))

		_, err := client.ValidateIDToken(t.Context(), encryptTo(t, algA256KW, encA256GCM, key, "", inside), options)
		require.NoError(t, err)
	})

	t.Run("ShouldNotUseASecretOfTheDecryptionKeys", func(t *testing.T) {
		client := newIDTokenClient(t, keys, func(c *Config) {
			c.IDTokenEncryption = Encryption{Alg: algECDHES}
			c.DecryptionKeys = StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key}}})
		})

		_, err := client.ValidateIDToken(t.Context(), encryptTo(t, algA256KW, encA256GCM, key, "", signed), options)
		require.ErrorIs(t, err, ErrDecryptionFailed)
	})
}

func TestClientSecretEncryptionFlows(t *testing.T) {
	key := testSecretKey(t, testSecretSHA256)

	t.Run("ShouldSignInAndRefreshWithoutDecryptionKeys", func(t *testing.T) {
		test := newCallbackTest(t, func(c *Config) {
			withSecretEncryption(t, algA256KW, encA256GCM)(c)

			c.DecryptionKeys = failingDecryptionKeys()
		})
		state := test.authorize(t)

		tokens := test.tokens(t, state, nil)
		tokens[paramIDToken] = encryptTo(t, algA256KW, encA256GCM, key, "", tokens[paramIDToken].(string))
		test.respond(http.StatusOK, tokens)

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
		require.NoError(t, err)

		_, err = test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
	})

	t.Run("ShouldDecryptASignedResponse", func(t *testing.T) {
		encryption := newSecretEncryption(t, algA256KW, encA256GCM)
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			c.Auth, c.AuthorizationEncryption = ClientSecretBasic(testAuthSecret), encryption
		})

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(encryptTo(t, algA256KW, encA256GCM, key, "", test.response(t, state, nil))))
		require.NoError(t, err)
	})

	t.Run("ShouldDecryptUserInfo", func(t *testing.T) {
		encryption := newSecretEncryption(t, algA256KW, encA256GCM)
		test := newUserInfoTest(t, func(c *Config) {
			c.Auth, c.UserInfoEncryption = ClientSecretBasic(testAuthSecret), encryption
			c.UserInfoSigningAlg, c.AllowIncompleteUserInfo = algRS256, true
		})

		body := encryptTo(t, algA256KW, encA256GCM, key, "", signedResponse(t, newTestKeys(t).rsa, map[string]any{ClaimSubject: "john"}))
		test.userInfo.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentTypeJWT, body)}

		info, err := test.client.UserInfo(t.Context(), test.result)
		require.NoError(t, err)
		assert.Equal(t, Claims{ClaimSubject: "john"}, info.Claims)
	})

	t.Run("ShouldNeedTheMetadataToAdvertiseIt", func(t *testing.T) {
		provider := newTestProvider(t)
		serveMetadata(provider, map[string]any{metadataIDTokenEncryptionAlgValuesSupported: []string{algRSAOAEP256}})

		config := provider.config()
		withSecretEncryption(t, algA256KW, encA256GCM)(&config)

		_, err := newTestClient(t, config).Authorize(t.Context(), testRedirectURI)
		require.ErrorIs(t, err, ErrMetadataUnsupported)
	})
}

func TestClientSecretEncryptedRequestObject(t *testing.T) {
	for _, tc := range newSecretEncryptionCases(t) {
		t.Run("ShouldSignThenEncrypt_"+string(tc.alg)+"_"+string(tc.enc), func(t *testing.T) {
			test := newRequestObjectTest(t, nil, func(c *Config) {
				c.Auth = ClientSecretBasic(testAuthSecret)
				c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) { return nil, assert.AnError })
			}, WithRequestEncryption(newSecretEncryption(t, tc.alg, tc.enc)))

			_, query := test.authorize(t)

			header, inner := decryptRequestObject(t, query.Get(paramRequest), string(tc.alg), string(tc.enc), tc.key)
			assert.Empty(t, header.KeyID)
			assert.Equal(t, "JWT", header.ExtraHeaders["cty"])

			_, claims := openRequestObject(t, inner)
			assert.Equal(t, query.Get(paramScope), claims[paramScope])
		})
	}

	t.Run("ShouldNotNeedTheKeysOfTheServer", func(t *testing.T) {
		test := newRequestObjectTest(t, func(_ *testProvider, document map[string]any) { delete(document, metadataJWKSURI) }, func(c *Config) {
			c.Auth, c.Scopes, c.Keys = ClientSecretBasic(testAuthSecret), []string{"profile"}, nil
		}, WithRequestEncryption(newSecretEncryption(t, algA256KW, encA256GCM)))

		test.authorize(t)
	})
}

func TestBackChannelLogoutClientSecretEncryption(t *testing.T) {
	keys := newTestKeys(t)

	payload, err := json.Marshal(testLogoutClaims(nil))
	require.NoError(t, err)

	signed := signPayload(t, keys.rsa, algRS256, jwtTypeLogout, payload)

	testCases := []struct {
		name string
		key  []byte
		err  error
	}{
		{name: "ShouldAcceptTheSecret", key: testSecretKey(t, testSecretSHA256)},
		{name: "ShouldRefuseAnotherSecret", key: []byte(strings.Repeat("x", 32)), err: ErrLogoutTokenInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sessions := &endedSessions{}
			client := newIDTokenClient(t, keys, withSecretEncryption(t, algA256KW, encA256GCM))

			err := client.BackChannelLogout(t.Context(), encryptTo(t, algA256KW, encA256GCM, tc.key, "", signed), sessions.end)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrDecryptionFailed)
				assert.Empty(t, sessions.tokens)

				return
			}

			require.NoError(t, err)
			assert.Len(t, sessions.tokens, 1)
		})
	}
}

func newSecretEncryptionCases(t *testing.T) []secretEncryptionCase {
	t.Helper()

	short, medium, long := testSecretKey(t, testSecretSHA256), testSecretKey(t, testSecretSHA384), testSecretKey(t, testSecretSHA512)

	return []secretEncryptionCase{
		{algA128KW, encA128CBCHS256, short[:16]},
		{algA192KW, encA192CBCHS384, short[:24]},
		{algA256KW, encA256CBCHS512, short},
		{algA128GCMKW, encA128GCM, short[:16]},
		{algA192GCMKW, encA192GCM, short[:24]},
		{algA256GCMKW, encA256GCM, short},
		{algDirect, encA128GCM, short[:16]},
		{algDirect, encA192GCM, short[:24]},
		{algDirect, encA256GCM, short},
		{algDirect, encA128CBCHS256, short},
		{algDirect, encA192CBCHS384, medium},
		{algDirect, encA256CBCHS512, long},
	}
}

func testSecretKey(t *testing.T, digest string) []byte {
	t.Helper()

	key, err := hex.DecodeString(digest)
	require.NoError(t, err)

	return key
}

func newSecretEncryption(t *testing.T, alg KeyManagementAlg, enc ContentEncryptionAlg) Encryption {
	t.Helper()

	encryption, err := NewClientSecretEncryption(testAuthSecret, alg, enc)
	require.NoError(t, err)

	return encryption
}

func withSecretEncryption(t *testing.T, alg KeyManagementAlg, enc ContentEncryptionAlg) func(*Config) {
	t.Helper()

	encryption := newSecretEncryption(t, alg, enc)

	return func(c *Config) {
		c.Auth, c.IDTokenEncryption = ClientSecretBasic(testAuthSecret), encryption
	}
}

type secretEncryptionCase struct {
	alg KeyManagementAlg
	enc ContentEncryptionAlg
	key []byte
}
