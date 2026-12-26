// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDecrypt(t *testing.T) {
	keys := newDecryptionKeys(t)
	signed := signIDToken(t, newTestKeys(t).rsa, algRS256, map[string]any{ClaimSubject: "john"})

	t.Run("ShouldDecryptEveryAlgorithm", func(t *testing.T) {
		client := newDecryptClient(t, StaticDecryptionKeys(keys.set()))

		for _, alg := range testEncryptionAlgs {
			for _, enc := range testEncryptionEncs {
				kid := "ec"
				if strings.HasPrefix(alg, "RSA") {
					kid = "rsa"
				}

				for _, header := range []string{kid, ""} {
					t.Run(alg+" "+enc+" "+header, func(t *testing.T) {
						token := encryptTo(t, alg, enc, keys.public(alg), header, signed)

						actual, err := client.decrypt(t.Context(), token, Encryption{Alg: KeyManagementAlg(alg), Enc: ContentEncryptionAlg(enc)})
						require.NoError(t, err)
						assert.Equal(t, signed, actual)
					})
				}
			}
		}
	})

	const (
		alg = algECDHESA256KW
		enc = encA256GCM
	)

	encryption := Encryption{Alg: KeyManagementAlg(alg), Enc: ContentEncryptionAlg(enc)}
	good := encryptTo(t, alg, enc, keys.ecdsa.Public(), "ec", signed)
	noKID := encryptTo(t, alg, enc, keys.ecdsa.Public(), "", signed)

	with := func(modify func(key *jose.JSONWebKey)) DecryptionKeys {
		key := jose.JSONWebKey{Key: keys.ecdsa, KeyID: "ec"}
		modify(&key)

		return StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
	}

	defaults := with(func(*jose.JSONWebKey) {})

	object, err := jose.ParseEncryptedCompact(good, []jose.KeyAlgorithm{alg}, []jose.ContentEncryption{enc})
	require.NoError(t, err)

	tampered := good[:len(good)-4] + "AAAA"

	t.Run("ShouldRefuseTheToken", func(t *testing.T) {
		testCases := []struct {
			name  string
			token string
			keys  DecryptionKeys
		}{
			{name: "ShouldRefuseASignedToken", token: signed},
			{name: "ShouldRefuseAnEmptyToken", token: ""},
			{name: "ShouldRefuseTheJSONSerialization", token: object.FullSerialize()},
			{name: "ShouldRefuseSurroundingWhiteSpace", token: good + "\n"},
			{name: "ShouldRefuseAnotherAlg", token: encryptTo(t, algECDHESA128KW, enc, keys.ecdsa.Public(), "ec", signed)},
			{name: "ShouldRefuseAnotherEnc", token: encryptTo(t, alg, encA128GCM, keys.ecdsa.Public(), "ec", signed)},
			{name: "ShouldRefuseAChangedToken", token: tampered},
			{name: "ShouldRefuseAWrongKey", token: good, keys: with(func(k *jose.JSONWebKey) { k.Key = keys.otherECDSA })},
			{name: "ShouldRefuseAWrongKeyWithoutAKid", token: noKID, keys: with(func(k *jose.JSONWebKey) { k.Key = keys.otherECDSA })},
			{name: "ShouldRefuseAKidWhichNoKeyHas", token: good, keys: with(func(k *jose.JSONWebKey) { k.KeyID = "other" })},
			{name: "ShouldRefuseAKeyWithoutTheKid", token: good, keys: with(func(k *jose.JSONWebKey) { k.KeyID = "" })},
			{name: "ShouldRefuseASigningKey", token: good, keys: with(func(k *jose.JSONWebKey) { k.Use = "sig" })},
			{name: "ShouldRefuseAKeyOfAnotherAlg", token: good, keys: with(func(k *jose.JSONWebKey) { k.Algorithm = algECDHES })},
			{name: "ShouldRefuseAKeyOfAnotherType", token: good, keys: with(func(k *jose.JSONWebKey) { k.Key = keys.rsa })},
			{name: "ShouldRefuseAPublicKey", token: good, keys: with(func(k *jose.JSONWebKey) { k.Key = keys.ecdsa.Public() })},
			{name: "ShouldRefuseAKeyForAnotherOperation", token: good, keys: with(func(k *jose.JSONWebKey) { k.KeyOps = []string{"sign"} })},
			{name: "ShouldRefuseANilKey", token: good, keys: with(func(k *jose.JSONWebKey) { k.Key = (*ecdsa.PrivateKey)(nil) })},
			{name: "ShouldRefuseAnEmptyKey", token: good, keys: with(func(k *jose.JSONWebKey) { k.Key = &ecdsa.PrivateKey{} })},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				source := tc.keys
				if source == nil {
					source = defaults
				}

				actual, err := newDecryptClient(t, source).decrypt(t.Context(), tc.token, encryption)

				require.ErrorIs(t, err, ErrDecryptionFailed)
				assert.EqualError(t, err, ErrDecryptionFailed.Error())
				assert.Empty(t, actual)
			})
		}
	})

	t.Run("ShouldRefuseWhatIsNotASignedTokenInside", func(t *testing.T) {
		testCases := []struct {
			name   string
			inside string
		}{
			{name: "ShouldRefuseAJWE", inside: good},
			{name: "ShouldRefuseJSON", inside: `{"sub":"john"}`},
			{name: "ShouldRefuseEmpty", inside: ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				token := encryptTo(t, alg, enc, keys.ecdsa.Public(), "ec", tc.inside)

				actual, err := newDecryptClient(t, defaults).decrypt(t.Context(), token, encryption)

				require.ErrorIs(t, err, ErrSignatureInvalid)
				assert.NotContains(t, err.Error(), "john")
				assert.Empty(t, actual)
			})
		}
	})

	t.Run("ShouldTryEachKeyWhichFitsWithoutAKid", func(t *testing.T) {
		source := StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: keys.otherECDSA},
			{Key: keys.ecdsa},
		}})

		actual, err := newDecryptClient(t, source).decrypt(t.Context(), noKID, encryption)

		require.NoError(t, err)
		assert.Equal(t, signed, actual)
	})

	t.Run("ShouldTryEachKeyOfAKid", func(t *testing.T) {
		source := StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: keys.otherECDSA, KeyID: "ec"},
			{Key: keys.ecdsa, KeyID: "ec", Algorithm: alg, Use: "enc"},
		}})

		actual, err := newDecryptClient(t, source).decrypt(t.Context(), good, encryption)

		require.NoError(t, err)
		assert.Equal(t, signed, actual)
	})

	t.Run("ShouldUseAKeyOfADevice", func(t *testing.T) {
		source := StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: opaqueRSA{keys.otherRSA}},
			{Key: opaqueRSA{keys.rsa}},
		}})
		token := encryptTo(t, algRSAOAEP, enc, keys.rsa.Public(), "", signed)

		actual, err := newDecryptClient(t, source).decrypt(t.Context(), token, Encryption{Alg: algRSAOAEP, Enc: enc})

		require.NoError(t, err)
		assert.Equal(t, signed, actual)
	})

	t.Run("ShouldReportKeysWhichCannotBeObtained", func(t *testing.T) {
		testCases := []struct {
			name   string
			source DecryptionKeys
		}{
			{name: "ShouldReportAFailure", source: failingDecryptionKeys()},
			{name: "ShouldReportANilSet", source: StaticDecryptionKeys(nil)},
			{name: "ShouldReportNoKeys", source: StaticDecryptionKeys(&jose.JSONWebKeySet{})},
			{name: "ShouldReportNilAnswers", source: decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) { return nil, nil })},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := newDecryptClient(t, tc.source).decrypt(t.Context(), good, encryption)

				require.ErrorIs(t, err, ErrKeysUnavailable)
				require.NotErrorIs(t, err, ErrDecryptionFailed)
				assert.Contains(t, err.Error(), "decryption keys")
			})
		}

		_, err := newDecryptClient(t, failingDecryptionKeys()).decrypt(t.Context(), good, encryption)
		assert.ErrorIs(t, err, errDecryptionSource)
	})
}

func TestStaticDecryptionKeys(t *testing.T) {
	keys := newDecryptionKeys(t)

	t.Run("ShouldKeepItsOwnList", func(t *testing.T) {
		set := keys.set()
		source := StaticDecryptionKeys(set)

		set.Keys[0] = jose.JSONWebKey{}
		set.Keys = nil

		actual, err := source.DecryptionKeys(t.Context())
		require.NoError(t, err)
		assert.Equal(t, keys.set().Keys, actual.Keys)

		actual.Keys[0] = jose.JSONWebKey{}

		again, err := source.DecryptionKeys(t.Context())
		require.NoError(t, err)
		assert.Equal(t, keys.set().Keys, again.Keys)
	})

	t.Run("ShouldPrintNoKey", func(t *testing.T) {
		source := StaticDecryptionKeys(keys.set())
		client := newDecryptClient(t, source)

		buffer := &bytes.Buffer{}
		logger := slog.New(slog.NewJSONHandler(buffer, nil))
		logger.Info("keys", "keys", source, "config", client.config)

		output := buffer.String()

		for _, verb := range []string{"%v", "%+v", "%#v", "%d", "%s", "%x", "%q"} {
			output += fmt.Sprintf(verb, source) + fmt.Sprintf(verb, client.config) + fmt.Sprintf(verb, client)
		}

		scalar, err := keys.ecdsa.Bytes()
		require.NoError(t, err)

		for _, secret := range []*big.Int{keys.rsa.D, keys.rsa.Primes[0], new(big.Int).SetBytes(scalar)} {
			assert.NotContains(t, output, secret.String())
			assert.NotContains(t, output, secret.Text(16))
			assert.NotContains(t, output, base64.RawURLEncoding.EncodeToString(secret.Bytes()))
		}

		assert.Equal(t, redactedText, fmt.Sprint(source))
	})
}

func TestEncryptionConfig(t *testing.T) {
	keys := newDecryptionKeys(t)

	valid := func() Config {
		return Config{
			Issuer: "https://idp.example.com", ClientID: "client", Auth: NoClientSecret(),
			UserInfoSigningAlg: algRS256, IntrospectionSigningAlg: algRS256,
			DecryptionKeys: StaticDecryptionKeys(keys.set()),
		}
	}

	members := map[string]func(*Config) *Encryption{
		"IDToken":       func(c *Config) *Encryption { return &c.IDTokenEncryption },
		"UserInfo":      func(c *Config) *Encryption { return &c.UserInfoEncryption },
		"Introspection": func(c *Config) *Encryption { return &c.IntrospectionEncryption },
	}

	for name, member := range members {
		t.Run("ShouldRefuseTheConfigurationOf"+name, func(t *testing.T) {
			testCases := []struct {
				name   string
				modify func(*Config)
			}{
				{name: "ShouldRefuseRSA15", modify: func(c *Config) { member(c).Alg = algRSA15 }},
				{name: "ShouldRefuseASymmetricAlg", modify: func(c *Config) { member(c).Alg = "A128KW" }},
				{name: "ShouldRefuseDirect", modify: func(c *Config) { member(c).Alg = "dir" }},
				{name: "ShouldRefuseAnUnknownEnc", modify: func(c *Config) { *member(c) = Encryption{Alg: algECDHES, Enc: "A128CBC"} }},
				{name: "ShouldRefuseAnEncWithoutAlg", modify: func(c *Config) { *member(c) = Encryption{Enc: encA128GCM} }},
				{name: "ShouldRefuseNoDecryptionKeys", modify: func(c *Config) { member(c).Alg = algECDHES; c.DecryptionKeys = nil }},
			}

			for _, tc := range testCases {
				t.Run(tc.name, func(t *testing.T) {
					config := valid()
					tc.modify(&config)

					client, err := NewClient(config)

					require.ErrorIs(t, err, ErrConfigInvalid)
					assert.Nil(t, client)
				})
			}
		})

		t.Run("ShouldDefaultTheEncOf"+name, func(t *testing.T) {
			config := valid()
			member(&config).Alg = algECDHES

			client, err := NewClient(config)
			require.NoError(t, err)

			assert.Equal(t, Encryption{Alg: algECDHES, Enc: encA128CBCHS256}, *member(&client.config))
		})
	}

	t.Run("ShouldRefuseUserInfoEncryptionWithoutItsSigningAlg", func(t *testing.T) {
		config := valid()
		config.UserInfoSigningAlg = ""
		config.UserInfoEncryption = Encryption{Alg: algECDHES}

		_, err := NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid)
	})

	t.Run("ShouldRefuseIntrospectionEncryptionWithoutItsSigningAlg", func(t *testing.T) {
		config := valid()
		config.IntrospectionSigningAlg = ""
		config.IntrospectionEncryption = Encryption{Alg: algECDHES}

		_, err := NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid)
	})

	t.Run("ShouldMergeAndCopyTheMetadata", func(t *testing.T) {
		document := `{"issuer":"https://idp.example.com",` +
			`"id_token_encryption_alg_values_supported":["a"],"id_token_encryption_enc_values_supported":["b"],` +
			`"userinfo_encryption_alg_values_supported":["c"],"userinfo_encryption_enc_values_supported":["d"],` +
			`"introspection_encryption_alg_values_supported":["e"],"introspection_encryption_enc_values_supported":["f"]}`

		var metadata Metadata

		require.NoError(t, json.Unmarshal([]byte(document), &metadata))

		data, err := json.Marshal(metadata)
		require.NoError(t, err)
		assert.JSONEq(t, document, string(data))

		assert.Equal(t, metadata, mergeMetadata(Metadata{Issuer: metadata.Issuer}, metadata))
		assert.Equal(t, metadata, mergeMetadata(metadata, Metadata{}))

		clone := metadata.clone()
		for _, list := range [][]string{
			metadata.IDTokenEncryptionAlgValuesSupported, metadata.IDTokenEncryptionEncValuesSupported,
			metadata.UserInfoEncryptionAlgValuesSupported, metadata.UserInfoEncryptionEncValuesSupported,
			metadata.IntrospectionEncryptionAlgValuesSupported, metadata.IntrospectionEncryptionEncValuesSupported,
		} {
			list[0] = "changed"
		}

		assert.Equal(t, []string{"a"}, clone.IDTokenEncryptionAlgValuesSupported)
		assert.Equal(t, []string{"b"}, clone.IDTokenEncryptionEncValuesSupported)
		assert.Equal(t, []string{"c"}, clone.UserInfoEncryptionAlgValuesSupported)
		assert.Equal(t, []string{"d"}, clone.UserInfoEncryptionEncValuesSupported)
		assert.Equal(t, []string{"e"}, clone.IntrospectionEncryptionAlgValuesSupported)
		assert.Equal(t, []string{"f"}, clone.IntrospectionEncryptionEncValuesSupported)
	})
}

func TestEncryptedIDToken(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)
	options := IDTokenOptions{Nonce: testNonce}
	signed := signIDToken(t, signing.rsa, algRS256, testClaims(nil))

	t.Run("ShouldValidateEveryAlgorithm", func(t *testing.T) {
		for _, alg := range testEncryptionAlgs {
			t.Run(alg, func(t *testing.T) {
				client := newIDTokenClient(t, signing, func(c *Config) {
					c.IDTokenEncryption = Encryption{Alg: KeyManagementAlg(alg)}
					c.DecryptionKeys = StaticDecryptionKeys(keys.set())
				})

				token, err := client.ValidateIDToken(t.Context(), encryptTo(t, alg, encA128CBCHS256, keys.public(alg), "", signed), options)
				require.NoError(t, err)

				assert.Equal(t, signed, token.Raw)
				assert.Equal(t, "john", token.Claims.Subject())
			})
		}
	})

	t.Run("ShouldRefuseTheToken", func(t *testing.T) {
		client := newIDTokenClient(t, signing, encryptedIDToken(keys))

		testCases := []struct {
			name  string
			token string
			err   error
		}{
			{"ShouldRefuseAnUnencryptedToken", signed, ErrDecryptionFailed},
			{"ShouldRefuseAnotherAlg", encryptTo(t, algECDHES, testEncEnc, keys.ecdsa.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAnotherEnc", encryptTo(t, testEncAlg, encA128GCM, keys.ecdsa.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAWrongKey", encryptTo(t, testEncAlg, testEncEnc, keys.otherECDSA.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAnUnsignedTokenInside", seal(t, keys, unsigned(t, testClaims(nil))), ErrSignatureInvalid},
			{"ShouldRefuseClaimsInside", seal(t, keys, `{"sub":"john"}`), ErrSignatureInvalid},
			{"ShouldRefuseADoublyEncryptedToken", seal(t, keys, seal(t, keys, signed)), ErrSignatureInvalid},
			{"ShouldRefuseAnotherSigningKey", seal(t, keys, signIDToken(t, keys.otherRSA, algRS256, testClaims(nil))), ErrSignatureInvalid},
			{"ShouldCheckTheClaimsInside", seal(t, keys, signIDToken(t, signing.rsa, algRS256, testClaims(map[string]any{claimAudience: "other"}))), ErrClaimInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				token, err := client.ValidateIDToken(t.Context(), tc.token, options)

				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, token)
				assert.NotContains(t, err.Error(), "john")
			})
		}
	})

	t.Run("ShouldNotQuoteWhatWasDecrypted", func(t *testing.T) {
		client := newIDTokenClient(t, signing, encryptedIDToken(keys))
		token := seal(t, keys, signIDToken(t, signing.rsa, algRS256, testClaims(map[string]any{claimIssuer: "https://private.example.com"})))

		_, err := client.ValidateIDToken(t.Context(), token, options)

		require.ErrorIs(t, err, ErrClaimInvalid)
		assert.NotContains(t, err.Error(), "private")
	})

	t.Run("ShouldRefuseAnEncryptedTokenWhenNoneIsConfigured", func(t *testing.T) {
		client := newIDTokenClient(t, signing, func(c *Config) { c.DecryptionKeys = StaticDecryptionKeys(keys.set()) })

		_, err := client.ValidateIDToken(t.Context(), seal(t, keys, signed), options)

		require.ErrorIs(t, err, ErrSignatureInvalid)
		require.NotErrorIs(t, err, ErrDecryptionFailed)
	})

	callback := func(t *testing.T, test callbackTest) (*Result, State, error) {
		t.Helper()

		state := test.authorize(t)
		members := test.tokens(t, state, nil)
		members[paramIDToken] = seal(t, keys, members[paramIDToken].(string))
		test.respond(http.StatusOK, members)

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

		return result, state, err
	}

	t.Run("ShouldSignInAndRefresh", func(t *testing.T) {
		test := newCallbackTest(t, encryptedIDToken(keys))

		result, state, err := callback(t, test)
		require.NoError(t, err)
		require.NotNil(t, result.IDToken)
		assert.Equal(t, 2, strings.Count(result.IDToken.Raw, "."))
		assert.Equal(t, "john", result.IDToken.Claims.Subject())

		members := test.tokens(t, state, nil)
		members[paramIDToken] = seal(t, keys, members[paramIDToken].(string))
		test.respond(http.StatusOK, members)

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, 2, strings.Count(refreshed.IDToken.Raw, "."))

		test.respond(http.StatusOK, test.tokens(t, state, nil))

		_, err = test.client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, ErrDecryptionFailed)
	})

	t.Run("ShouldDecryptWithKeysWhichWereRotatedDuringTheRequest", func(t *testing.T) {
		var calls int

		test := newCallbackTest(t, func(c *Config) {
			encryptedIDToken(keys)(c)
			c.DecryptionKeys = decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) {
				if calls++; calls == 1 {
					return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.otherECDSA, KeyID: "old"}}}, nil
				}

				return keys.set(), nil
			})
		})

		result, _, err := callback(t, test)

		require.NoError(t, err)
		assert.NotNil(t, result.IDToken)
		assert.Equal(t, 2, calls)
	})

	t.Run("ShouldRefuseAnUnencryptedTokenOfTheCallback", func(t *testing.T) {
		test := newCallbackTest(t, encryptedIDToken(keys))
		state := test.authorize(t)
		test.respond(http.StatusOK, test.tokens(t, state, nil))

		result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

		require.ErrorIs(t, err, ErrDecryptionFailed)
		assert.Nil(t, result)
		assertNoSecrets(t, err, state)
	})

	t.Run("ShouldValidateTheTokenOfAGrant", func(t *testing.T) {
		test := newGrantTest(t, encryptedIDToken(keys), nil)
		test.token.responses = []http.HandlerFunc{serveJSON(http.StatusOK, map[string]any{
			paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: seal(t, keys, test.idToken(t, nil)),
		})}

		result, err := test.client.Password(t.Context(), "john", "password")
		require.NoError(t, err)
		require.NotNil(t, result.IDToken)
		assert.Equal(t, 2, strings.Count(result.IDToken.Raw, "."))
	})

	t.Run("ShouldNotSendACredentialWithoutTheKeys", func(t *testing.T) {
		testCases := []struct {
			name   string
			source DecryptionKeys
		}{
			{name: "ShouldReportAFailure", source: failingDecryptionKeys()},
			{name: "ShouldReportANilSet", source: StaticDecryptionKeys(nil)},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newCallbackTest(t, func(c *Config) {
					encryptedIDToken(keys)(c)
					c.DecryptionKeys = tc.source
					c.Metadata.DeviceAuthorizationEndpoint = c.Issuer + "/token"
				})
				state := test.authorize(t)

				_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
				require.ErrorIs(t, err, ErrKeysUnavailable)

				stored := test.client.ResultFromRefreshToken(testRefresh)

				_, err = test.client.Refresh(t.Context(), stored)
				require.ErrorIs(t, err, ErrKeysUnavailable)

				_, err = test.client.Password(t.Context(), "john", "password")
				require.ErrorIs(t, err, ErrKeysUnavailable)

				_, err = test.client.JWTBearer(t.Context(), "a.b.c")
				require.ErrorIs(t, err, ErrKeysUnavailable)

				_, err = test.client.DeviceWait(t.Context(), newTestDeviceOpenID(test.provider.URL))
				require.ErrorIs(t, err, ErrKeysUnavailable)

				_, err = test.client.DeviceAuthorize(t.Context())
				require.ErrorIs(t, err, ErrKeysUnavailable)

				assert.Empty(t, test.token.requests)
			})
		}
	})

	t.Run("ShouldNotAskForTheKeysWithoutOpenID", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) {
			encryptedIDToken(keys)(c)
			c.DecryptionKeys = failingDecryptionKeys()
			c.Metadata.IDTokenEncryptionAlgValuesSupported = []string{algRSAOAEP}
		}, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})

		_, err := test.client.ClientCredentials(t.Context(), WithScopes("api"))
		require.NoError(t, err)
	})

	t.Run("ShouldAskForTheVerificationKeysFirst", func(t *testing.T) {
		test := newGrantTest(t, func(c *Config) {
			encryptedIDToken(keys)(c)
			c.DecryptionKeys = failingDecryptionKeys()
			c.Keys = failingKeys{err: errDeviceKeys}
		}, nil)

		_, err := test.client.Password(t.Context(), "john", "password")

		require.ErrorIs(t, err, errDeviceKeys)
		require.NotErrorIs(t, err, errDecryptionSource)
		assert.Contains(t, err.Error(), "verification keys")
	})

	t.Run("ShouldRefuseAnAlgorithmWhichIsNotAdvertised", func(t *testing.T) {
		testCases := []struct {
			name   string
			modify func(*Metadata)
		}{
			{name: "ShouldRefuseTheAlg", modify: func(m *Metadata) { m.IDTokenEncryptionAlgValuesSupported = []string{algRSAOAEP} }},
			{name: "ShouldRefuseTheEnc", modify: func(m *Metadata) { m.IDTokenEncryptionEncValuesSupported = []string{encA128GCM} }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				asked := false
				test := newCallbackTest(t, encryptedIDToken(keys))
				state := test.authorize(t)

				config := test.client.config
				config.DecryptionKeys = decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) {
					asked = true

					return nil, errDecryptionSource
				})
				tc.modify(&config.Metadata)

				client := newTestClient(t, config)

				_, err := client.Authorize(t.Context(), testRedirectURI)
				require.ErrorIs(t, err, ErrMetadataUnsupported)

				_, err = client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
				require.ErrorIs(t, err, ErrMetadataUnsupported)

				_, err = client.Password(t.Context(), "john", "password")
				require.ErrorIs(t, err, ErrMetadataUnsupported)

				_, err = client.DeviceWait(t.Context(), newTestDeviceOpenID(test.provider.URL))
				require.ErrorIs(t, err, ErrMetadataUnsupported)

				_, err = client.DeviceAuthorize(t.Context())
				require.ErrorIs(t, err, ErrMetadataUnsupported)

				_, err = client.Authorize(t.Context(), testRedirectURI, WithScopes("api"))
				require.NoError(t, err)

				assert.Empty(t, test.token.requests)
				assert.False(t, asked)
			})
		}
	})
}

func TestEncryptedIDTokenDeviceWait(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)

	claims := testClaims(map[string]any{claimIssuer: "https://issuer.example", claimAccessTokenHash: testAccessHash})
	delete(claims, paramNonce)

	answer := replyJSON(http.StatusOK, map[string]any{
		paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: seal(t, keys, signIDToken(t, signing.rsa, algRS256, claims)),
	})

	scripted := func(fails func(call int) bool) DecryptionKeys {
		var calls int

		return decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) {
			if calls++; fails(calls) {
				return nil, errDecryptionSource
			}

			return keys.set(), nil
		})
	}

	start := func(t *testing.T, source DecryptionKeys, replies ...reply) *deviceTest {
		t.Helper()

		return newDeviceTest(t, func(c *Config) {
			encryptedIDToken(keys)(c)
			c.DecryptionKeys = source
			c.Keys = testPublicKeys(signing)
		}, replies...)
	}

	t.Run("ShouldBackOffWhenTheKeysFail", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := start(t, scripted(func(call int) bool { return call == 2 }), replyPending, answer)

			result, err := test.client.DeviceWait(t.Context(), newTestDeviceOpenID("https://issuer.example"))
			require.NoError(t, err)

			assert.NotNil(t, result.IDToken)
			assert.Equal(t, seconds(15, 20), test.times)
		})
	})

	t.Run("ShouldReturnTheFifthFailureWithoutAPoll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := start(t, scripted(func(call int) bool { return call > 1 }), answer)

			_, err := test.client.DeviceWait(t.Context(), newTestDeviceOpenID("https://issuer.example"))

			require.ErrorIs(t, err, ErrKeysUnavailable)
			require.ErrorIs(t, err, errDecryptionSource)
			assert.Empty(t, test.times)
		})
	})
}

func TestEncryptedIDTokenShouldNotNameAnAudience(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)
	client := newIDTokenClient(t, signing, encryptedIDToken(keys))
	signed := signIDToken(t, signing.rsa, algRS256, testClaims(map[string]any{claimAudience: []string{"client", "project"}, claimAuthorizedParty: "client"}))

	_, err := client.ValidateIDToken(t.Context(), seal(t, keys, signed), IDTokenOptions{Nonce: testNonce})

	require.ErrorIs(t, err, ErrClaimInvalid)
	assert.ErrorContains(t, err, "has an audience which is not trusted")
	assert.NotContains(t, err.Error(), "project")
}

func TestEncryptedUserInfo(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)
	signed := signedResponse(t, signing.rsa, map[string]any{ClaimSubject: "john"})

	configure := func(alg string) func(*Config) {
		return func(c *Config) {
			c.UserInfoSigningAlg = algRS256
			c.AllowIncompleteUserInfo = true
			c.UserInfoEncryption = Encryption{Alg: KeyManagementAlg(alg)}
			c.DecryptionKeys = StaticDecryptionKeys(keys.set())
		}
	}

	respond := func(body string) http.HandlerFunc { return serveContent(http.StatusOK, contentTypeJWT, body) }

	t.Run("ShouldDecryptEveryAlgorithm", func(t *testing.T) {
		for _, alg := range testEncryptionAlgs {
			t.Run(alg, func(t *testing.T) {
				test := newUserInfoTest(t, configure(alg))
				test.userInfo.responses = []http.HandlerFunc{respond(encryptTo(t, alg, encA128CBCHS256, keys.public(alg), "", signed) + "\r\n")}

				info, err := test.client.UserInfo(t.Context(), test.result)
				require.NoError(t, err)

				assert.Equal(t, Claims{ClaimSubject: "john"}, info.Claims)
				assert.Equal(t, contentTypeJWT, test.userInfo.requests[0].header.Get(headerAccept))
			})
		}
	})

	const alg = testEncAlg

	sealed := func(inside string) string {
		return encryptTo(t, alg, encA128CBCHS256, keys.ecdsa.Public(), "ec", inside)
	}

	t.Run("ShouldRefuseTheResponse", func(t *testing.T) {
		testCases := []struct {
			name string
			body string
			err  error
		}{
			{"ShouldRefuseAnUnencryptedResponse", signed, ErrDecryptionFailed},
			{"ShouldRefuseAnotherAlg", encryptTo(t, algECDHES, encA128CBCHS256, keys.ecdsa.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAnotherEnc", encryptTo(t, alg, encA128GCM, keys.ecdsa.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAWrongKey", encryptTo(t, alg, encA128CBCHS256, keys.otherECDSA.Public(), "ec", signed), ErrDecryptionFailed},
			{"ShouldRefuseAnUnsignedTokenInside", sealed(unsigned(t, map[string]any{ClaimSubject: "john"})), ErrSignatureInvalid},
			{"ShouldRefuseJSONInside", sealed(`{"sub":"john"}`), ErrSignatureInvalid},
			{"ShouldRefuseADoublyEncryptedResponse", sealed(sealed(signed)), ErrSignatureInvalid},
			{"ShouldRefuseAnotherSigningKey", sealed(signedResponse(t, keys.otherRSA, map[string]any{ClaimSubject: "john"})), ErrSignatureInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newUserInfoTest(t, configure(alg))
				test.userInfo.responses = []http.HandlerFunc{respond(tc.body)}

				info, err := test.client.UserInfo(t.Context(), test.result)

				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.Nil(t, info)
				assert.NotContains(t, err.Error(), "john")
			})
		}
	})

	t.Run("ShouldCheckTheContentTypeFirst", func(t *testing.T) {
		test := newUserInfoTest(t, configure(alg))
		test.userInfo.responses = []http.HandlerFunc{serveContent(http.StatusOK, "application/jose", sealed(signed))}

		_, err := test.client.UserInfo(t.Context(), test.result)

		require.ErrorIs(t, err, ErrResponseInvalid)
		require.NotErrorIs(t, err, ErrDecryptionFailed)
	})

	t.Run("ShouldRefuseAnEncryptedResponseWhenNoneIsConfigured", func(t *testing.T) {
		test := newUserInfoTest(t, func(c *Config) { c.UserInfoSigningAlg = algRS256 })
		test.userInfo.responses = []http.HandlerFunc{respond(sealed(signed))}

		_, err := test.client.UserInfo(t.Context(), test.result)

		require.ErrorIs(t, err, ErrSignatureInvalid)
		require.NotErrorIs(t, err, ErrDecryptionFailed)
	})

	t.Run("ShouldNotSendTheTokenWithoutTheKeys", func(t *testing.T) {
		test := newUserInfoTest(t, func(c *Config) {
			configure(alg)(c)
			c.DecryptionKeys = failingDecryptionKeys()
		})

		_, err := test.client.UserInfo(t.Context(), test.result)

		require.ErrorIs(t, err, ErrKeysUnavailable)
		require.NotErrorIs(t, err, ErrResponseInvalid)
		assert.Empty(t, test.userInfo.requests)
	})

	t.Run("ShouldNotSendTheTokenForAnAlgorithmWhichIsNotAdvertised", func(t *testing.T) {
		testCases := []struct {
			name   string
			modify func(*Metadata)
		}{
			{name: "ShouldRefuseTheAlg", modify: func(m *Metadata) { m.UserInfoEncryptionAlgValuesSupported = []string{algRSAOAEP} }},
			{name: "ShouldRefuseTheEnc", modify: func(m *Metadata) { m.UserInfoEncryptionEncValuesSupported = []string{encA128GCM} }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newUserInfoTest(t, func(c *Config) {
					configure(alg)(c)
					c.DecryptionKeys = failingDecryptionKeys()
					tc.modify(&c.Metadata)
				})

				_, err := test.client.UserInfo(t.Context(), test.result)

				require.ErrorIs(t, err, ErrMetadataUnsupported)
				assert.Empty(t, test.userInfo.requests)
			})
		}
	})
}

func TestOrderOfTheKeys(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)

	const (
		loadDecryption   = "decryption keys"
		loadVerification = "verification keys"
		send             = "request"
	)

	var order []string

	configure := func(c *Config) {
		encryption := Encryption{Alg: testEncAlg, Enc: testEncEnc}
		c.AllowIncompleteUserInfo = true
		c.UserInfoSigningAlg, c.IntrospectionSigningAlg = algRS256, algRS256
		c.IDTokenEncryption, c.UserInfoEncryption, c.IntrospectionEncryption = encryption, encryption, encryption
		c.DecryptionKeys = decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) {
			order = append(order, loadDecryption)

			return keys.set(), nil
		})
		c.Keys = keySourceFunc(func(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
			order = append(order, loadVerification)

			return testPublicKeys(signing).Keys(ctx, uri, fresh)
		})
	}
	withoutKeys := func(c *Config) {
		configure(c)
		c.Scopes = []string{"a"}
		c.Keys, c.Discovery = nil, DiscoveryDisabled
		c.Metadata = Metadata{TokenEndpoint: c.Issuer + "/token", UserInfoEndpoint: c.Issuer + "/userinfo", IntrospectionEndpoint: c.Issuer + "/introspect"}
	}
	recorded := func(respond http.HandlerFunc) []http.HandlerFunc {
		return []http.HandlerFunc{func(w http.ResponseWriter, r *http.Request) {
			order = append(order, send)

			respond(w, r)
		}}
	}

	testCases := []struct {
		name string
		call func(*testing.T, func(*Config)) error
	}{
		{name: "UserInfo", call: func(t *testing.T, configure func(*Config)) error {
			test := newUserInfoTest(t, configure)
			test.userInfo.responses = recorded(serveContent(http.StatusOK, contentTypeJWT,
				seal(t, keys, signedResponse(t, signing.rsa, map[string]any{ClaimSubject: "john"}))))

			_, err := test.client.UserInfo(t.Context(), test.result)

			return err
		}},
		{name: "Introspect", call: func(t *testing.T, configure func(*Config)) error {
			test := newOperationTest(t, configure, nil)

			payload, err := json.Marshal(introspectionClaims(test.provider.URL, nil))
			require.NoError(t, err)

			test.endpoint.responses = recorded(serveContent(http.StatusOK, contentTypeIntrospectionJWT,
				seal(t, keys, signPayload(t, signing.rsa, algRS256, jwtTypeIntrospection, payload))))

			_, err = test.client.Introspect(t.Context(), testToken, "")

			return err
		}},
		{name: "Callback", call: func(t *testing.T, configure func(*Config)) error {
			test := newCallbackTest(t, configure)
			state := newDPoPState(test.provider.URL, nil)
			state.Version = 1
			members := test.tokens(t, state, nil)
			members[paramIDToken] = seal(t, keys, signIDToken(t, signing.rsa, algRS256, test.claims(state, nil)))
			test.token.responses = recorded(serveJSON(http.StatusOK, members))

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			return err
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			order = nil

			require.NoError(t, tc.call(t, configure))
			assert.Equal(t, []string{loadDecryption, send, loadDecryption, loadVerification}, order)

			order = nil

			require.ErrorIs(t, tc.call(t, withoutKeys), ErrEndpointMissing)
			assert.Empty(t, order)
		})
	}
}

func TestEncryptedIntrospection(t *testing.T) {
	keys := newDecryptionKeys(t)
	signing := newTestKeys(t)

	configure := func(alg string) func(*Config) {
		return func(c *Config) {
			c.IntrospectionSigningAlg = algRS256
			c.Keys = testPublicKeys(signing)
			c.IntrospectionEncryption = Encryption{Alg: KeyManagementAlg(alg)}
			c.DecryptionKeys = StaticDecryptionKeys(keys.set())
		}
	}

	run := func(t *testing.T, config func(*Config), contentType string, build func(signed string) string) (*Introspection, operationTest, error) {
		t.Helper()

		test := newOperationTest(t, config, nil, nil)

		payload, err := json.Marshal(introspectionClaims(test.provider.URL, nil))
		require.NoError(t, err)

		signed := signPayload(t, signing.rsa, algRS256, jwtTypeIntrospection, payload)
		test.endpoint.responses = []http.HandlerFunc{serveContent(http.StatusOK, contentType, build(signed))}

		answer, err := test.client.Introspect(t.Context(), testToken, "")

		return answer, test, err
	}

	t.Run("ShouldDecryptEveryAlgorithm", func(t *testing.T) {
		for _, alg := range testEncryptionAlgs {
			t.Run(alg, func(t *testing.T) {
				answer, test, err := run(t, configure(alg), contentTypeIntrospectionJWT, func(signed string) string {
					return encryptTo(t, alg, encA128CBCHS256, keys.public(alg), "", signed) + "\n"
				})
				require.NoError(t, err)

				assert.True(t, answer.Active)
				assert.Equal(t, contentTypeIntrospectionJWT, test.endpoint.requests[0].header.Get(headerAccept))
			})
		}
	})

	const alg = testEncAlg

	sealed := func(inside string) string {
		return encryptTo(t, alg, encA128CBCHS256, keys.ecdsa.Public(), "ec", inside)
	}

	t.Run("ShouldRefuseTheResponse", func(t *testing.T) {
		testCases := []struct {
			name  string
			build func(signed string) string
			err   error
		}{
			{"ShouldRefuseAnUnencryptedResponse", func(signed string) string { return signed }, ErrDecryptionFailed},
			{"ShouldRefuseAnotherAlg", func(signed string) string {
				return encryptTo(t, algECDHES, encA128CBCHS256, keys.ecdsa.Public(), "ec", signed)
			}, ErrDecryptionFailed},
			{"ShouldRefuseAnotherEnc", func(signed string) string {
				return encryptTo(t, alg, encA128GCM, keys.ecdsa.Public(), "ec", signed)
			}, ErrDecryptionFailed},
			{"ShouldRefuseAWrongKey", func(signed string) string {
				return encryptTo(t, alg, encA128CBCHS256, keys.otherECDSA.Public(), "ec", signed)
			}, ErrDecryptionFailed},
			{"ShouldRefuseAnUnsignedTokenInside", func(string) string {
				return sealed(unsigned(t, map[string]any{claimTokenIntrospection: map[string]any{claimActive: true}}))
			}, ErrSignatureInvalid},
			{"ShouldRefuseJSONInside", func(string) string { return sealed(`{"active":true}`) }, ErrSignatureInvalid},
			{"ShouldRefuseADoublyEncryptedResponse", func(signed string) string { return sealed(sealed(signed)) }, ErrSignatureInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				answer, _, err := run(t, configure(alg), contentTypeIntrospectionJWT, tc.build)

				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.Nil(t, answer)
			})
		}
	})

	t.Run("ShouldCheckTheContentTypeFirst", func(t *testing.T) {
		_, _, err := run(t, configure(alg), contentTypeJWT, sealed)

		require.ErrorIs(t, err, ErrResponseInvalid)
		require.NotErrorIs(t, err, ErrDecryptionFailed)
	})

	t.Run("ShouldRefuseAnEncryptedResponseWhenNoneIsConfigured", func(t *testing.T) {
		_, _, err := run(t, func(c *Config) {
			c.IntrospectionSigningAlg = algRS256
			c.Keys = testPublicKeys(signing)
		}, contentTypeIntrospectionJWT, sealed)

		require.ErrorIs(t, err, ErrSignatureInvalid)
		require.NotErrorIs(t, err, ErrDecryptionFailed)
	})

	t.Run("ShouldNotSendTheTokenWithoutTheKeys", func(t *testing.T) {
		_, test, err := run(t, func(c *Config) {
			configure(alg)(c)
			c.DecryptionKeys = failingDecryptionKeys()
		}, contentTypeIntrospectionJWT, sealed)

		require.ErrorIs(t, err, ErrKeysUnavailable)
		require.NotErrorIs(t, err, ErrResponseInvalid)
		assert.Empty(t, test.endpoint.requests)
	})

	t.Run("ShouldNotSendTheTokenForAnAlgorithmWhichIsNotAdvertised", func(t *testing.T) {
		testCases := []struct {
			name   string
			modify func(*Metadata)
		}{
			{name: "ShouldRefuseTheAlg", modify: func(m *Metadata) { m.IntrospectionEncryptionAlgValuesSupported = []string{algRSAOAEP} }},
			{name: "ShouldRefuseTheEnc", modify: func(m *Metadata) { m.IntrospectionEncryptionEncValuesSupported = []string{encA128GCM} }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, test, err := run(t, func(c *Config) {
					configure(alg)(c)
					c.DecryptionKeys = failingDecryptionKeys()
					tc.modify(&c.Metadata)
				}, contentTypeIntrospectionJWT, sealed)

				require.ErrorIs(t, err, ErrMetadataUnsupported)
				assert.Empty(t, test.endpoint.requests)
			})
		}
	})
}

func FuzzDecrypt(f *testing.F) {
	keys := newDecryptionKeys(f)
	set := keys.set()
	set.Keys = append(set.Keys, jose.JSONWebKey{Key: opaqueRSA{keys.rsa}}, jose.JSONWebKey{Key: keys.otherECDSA})
	client := newDecryptClient(f, StaticDecryptionKeys(set))

	algs := slices.Clone(testEncryptionAlgs)

	for i, alg := range algs {
		enc := testEncryptionEncs[i%len(testEncryptionEncs)]
		f.Add(i, encryptTo(f, alg, enc, keys.public(alg), "", "a.b.c"))
	}

	f.Add(0, "a.b.c.d.e")
	f.Add(1, "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOEdDTSJ9....")

	f.Fuzz(func(t *testing.T, index int, raw string) {
		index = int(uint(index) % uint(len(algs)))

		plaintext, err := client.decrypt(t.Context(), raw, Encryption{Alg: KeyManagementAlg(algs[index]), Enc: ContentEncryptionAlg(testEncryptionEncs[index%len(testEncryptionEncs)])})
		if err == nil {
			assert.Equal(t, 2, strings.Count(plaintext, "."))
			return
		}

		assert.True(t, errors.Is(err, ErrDecryptionFailed) || errors.Is(err, ErrSignatureInvalid))
		assert.Empty(t, plaintext)
	})
}

type decryptionTestKeys struct {
	rsa, otherRSA     *rsa.PrivateKey
	ecdsa, otherECDSA *ecdsa.PrivateKey
}

func newDecryptionKeys(t testing.TB) decryptionTestKeys {
	t.Helper()

	keys, err := generateDecryptionKeys()
	require.NoError(t, err)

	return keys
}

func (k decryptionTestKeys) public(alg string) any {
	if strings.HasPrefix(alg, "RSA") {
		return k.rsa.Public()
	}

	return k.ecdsa.Public()
}

func (k decryptionTestKeys) set() *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: k.rsa, KeyID: "rsa", Use: "enc"},
		{Key: k.ecdsa, KeyID: "ec", Use: "enc"},
	}}
}

func encryptTo(t testing.TB, alg, enc string, key any, kid, plaintext string) string {
	t.Helper()

	encrypter, err := jose.NewEncrypter(jose.ContentEncryption(enc),
		jose.Recipient{Algorithm: jose.KeyAlgorithm(alg), Key: key, KeyID: kid},
		(&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	object, err := encrypter.Encrypt([]byte(plaintext))
	require.NoError(t, err)

	token, err := object.CompactSerialize()
	require.NoError(t, err)

	return token
}

type decryptionKeysFunc func(ctx context.Context) (*jose.JSONWebKeySet, error)

func (f decryptionKeysFunc) DecryptionKeys(ctx context.Context) (*jose.JSONWebKeySet, error) {
	return f(ctx)
}

func failingDecryptionKeys() DecryptionKeys {
	return decryptionKeysFunc(func(context.Context) (*jose.JSONWebKeySet, error) { return nil, errDecryptionSource })
}

type opaqueRSA struct{ key *rsa.PrivateKey }

func (o opaqueRSA) DecryptKey(encrypted []byte, _ jose.Header) ([]byte, error) {
	return rsa.DecryptOAEP(sha1.New(), nil, o.key, encrypted, nil)
}

func newDecryptClient(t testing.TB, source DecryptionKeys) *Client {
	t.Helper()

	return newIDTokenClient(t, newSigningKeys(t), func(c *Config) {
		c.Keys = StaticKeys(&jose.JSONWebKeySet{})
		c.DecryptionKeys = source
	})
}

func encryptedIDToken(keys decryptionTestKeys) func(*Config) {
	return func(c *Config) {
		c.IDTokenEncryption = Encryption{Alg: testEncAlg, Enc: testEncEnc}
		c.DecryptionKeys = StaticDecryptionKeys(keys.set())
	}
}

func seal(t testing.TB, keys decryptionTestKeys, inside string) string {
	t.Helper()

	return encryptTo(t, testEncAlg, testEncEnc, keys.ecdsa.Public(), "ec", inside)
}

func unsigned(t testing.TB, claims any) string {
	t.Helper()

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func newTestDeviceOpenID(issuer string) *DeviceAuthorization {
	device := newTestDevice(issuer)
	device.Scopes = []string{ScopeOpenID}

	return device
}

func signedResponse(t testing.TB, key any, claims map[string]any) string {
	t.Helper()

	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: algRS256, Key: key}, nil)
	require.NoError(t, err)

	signature, err := signer.Sign(payload)
	require.NoError(t, err)

	token, err := signature.CompactSerialize()
	require.NoError(t, err)

	return token
}

func newSigningKeys(t testing.TB) testKeys {
	t.Helper()

	keys, err := generateTestKeys()
	require.NoError(t, err)

	return keys
}
