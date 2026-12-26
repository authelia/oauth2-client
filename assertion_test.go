// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/cryptosigner"
	"authelia.com/provider/jose/jwt"
)

func TestSignAssertion(t *testing.T) {
	keys := newTestKeys(t)

	newClient := func(t *testing.T, configure func(*Config)) (*Client, *testProvider) {
		t.Helper()

		provider := newTestProvider(t)
		config := provider.config()

		if configure != nil {
			configure(&config)
		}

		return newTestClient(t, config), provider
	}

	testCases := []struct {
		name   string
		key    any
		alg    SigningAlg
		kid    string
		header string
		verify any
	}{
		{"ShouldSignWithRS256", keys.rsa, algRS256, "rsa", "rsa", keys.rsa.Public()},
		{"ShouldSignWithES256", keys.ecdsa, algES256, "ec", "ec", keys.ecdsa.Public()},
		{"ShouldSignWithEdDSA", keys.ed25519, algEdDSA, "", "", keys.ed25519.Public()},
		{"ShouldSignWithAnOpaqueSigner", cryptosigner.Opaque(keys.ecdsa), algES256, "hsm", "hsm", keys.ecdsa.Public()},
		{"ShouldUseTheKeyIDOfAJWK", jose.JSONWebKey{Key: keys.ecdsa, KeyID: "jwk"}, algES256, "", "jwk", keys.ecdsa.Public()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client, provider := newClient(t, nil)

			assertion, err := client.SignAssertion(AssertionClaims{Subject: "peter"}, tc.key, tc.alg, tc.kid)
			require.NoError(t, err)

			header, claims := parseSigned(t, assertion, tc.alg, tc.verify)

			assert.Equal(t, string(tc.alg), header.Algorithm)
			assert.Equal(t, tc.header, header.KeyID)
			assert.Equal(t, map[jose.HeaderKey]any{jose.HeaderType: "JWT"}, header.ExtraHeaders)

			delete(claims, claimID)

			assert.Equal(t, map[string]any{
				claimIssuer:   "client",
				ClaimSubject:  "peter",
				claimAudience: provider.URL,
				claimIssuedAt: float64(testNow.Unix()),
				claimExpiry:   float64(testNow.Unix() + 300),
			}, claims)
			assert.Zero(t, provider.calls.Load())
		})
	}

	t.Run("ShouldSignEveryField", func(t *testing.T) {
		client, _ := newClient(t, func(c *Config) { c.Rand = bytes.NewReader(bytes.Repeat([]byte{0xfb}, 32)) })
		extra := map[string]any{"groups": []any{"admin"}, claimNotBefore: testNow.Unix()}

		assertion, err := client.SignAssertion(AssertionClaims{
			Issuer: "https://issuer.example.com", Subject: "peter", Audience: "https://audience.example.com",
			Lifetime: time.Second, Extra: extra,
		}, keys.ecdsa, algES256, "ec")
		require.NoError(t, err)

		_, claims := parseSigned(t, assertion, algES256, keys.ecdsa.Public())

		assert.Equal(t, map[string]any{
			claimIssuer:    "https://issuer.example.com",
			ClaimSubject:   "peter",
			claimAudience:  "https://audience.example.com",
			claimIssuedAt:  float64(testNow.Unix()),
			claimExpiry:    float64(testNow.Unix() + 1),
			claimID:        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)),
			"groups":       []any{"admin"},
			claimNotBefore: float64(testNow.Unix()),
		}, claims)
		assert.Equal(t, map[string]any{"groups": []any{"admin"}, claimNotBefore: testNow.Unix()}, extra)
	})

	t.Run("ShouldSignANumberAsANumber", func(t *testing.T) {
		client, _ := newClient(t, nil)

		assertion, err := client.SignAssertion(AssertionClaims{Subject: "peter", Extra: map[string]any{
			"n":            json.Number("12345678901234567890.10"),
			"nested":       map[string]any{"list": []any{json.Number("5"), json.Number("6")}},
			"field":        struct{ N json.Number }{"7"},
			"keys":         map[json.Number]int{"9": 1},
			claimNotBefore: json.Number("1"),
			"text":         "5",
		}}, keys.ecdsa, algES256, "")
		require.NoError(t, err)

		signed, err := jose.ParseSignedCompact(assertion, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)

		payload, err := signed.Verify(keys.ecdsa.Public())
		require.NoError(t, err)

		var claims map[string]json.RawMessage

		require.NoError(t, json.Unmarshal(payload, &claims))

		for name, expected := range map[string]string{
			"n": `12345678901234567890.10`, "nested": `{"list":[5,6]}`, "field": `{"N":7}`, "keys": `{"9":1}`,
			claimNotBefore: `1`, "text": `"5"`,
		} {
			assert.Equal(t, expected, string(claims[name]), name)
		}
	})

	t.Run("ShouldUseANewIdentifierEachTime", func(t *testing.T) {
		client, _ := newClient(t, nil)
		ids := make([]any, 0, 2)

		for range 2 {
			assertion, err := client.SignAssertion(AssertionClaims{Subject: "peter"}, keys.ecdsa, algES256, "")
			require.NoError(t, err)

			_, claims := parseSigned(t, assertion, algES256, keys.ecdsa.Public())
			require.NotEmpty(t, claims[claimID])

			ids = append(ids, claims[claimID])
		}

		assert.NotEqual(t, ids[0], ids[1])
	})

	t.Run("ShouldKeepTheTypeOfTheClientAssertion", func(t *testing.T) {
		auth, err := PrivateKeyJWT(keys.ecdsa, algES256, "ec")
		require.NoError(t, err)

		req := newTestAuthRequest(testClientID)
		require.NoError(t, auth.Authenticate(t.Context(), req))

		header, _ := parseAssertion(t, req.Form, algES256, keys.ecdsa.Public())

		assert.Equal(t, "client-authentication+jwt", header.ExtraHeaders[jose.HeaderType])
	})

	valid := AssertionClaims{Subject: "peter"}

	with := func(change func(*AssertionClaims)) AssertionClaims {
		claims := valid
		change(&claims)

		return claims
	}

	extra := func(name string, value any) AssertionClaims {
		return with(func(c *AssertionClaims) { c.Extra = map[string]any{name: value} })
	}

	type refusal struct {
		name   string
		claims AssertionClaims
		key    any
		alg    SigningAlg
	}

	refusals := []refusal{
		{"ShouldRefuseNoSubject", AssertionClaims{}, keys.ecdsa, algES256},
		{"ShouldRefuseANegativeLifetime", with(func(c *AssertionClaims) { c.Lifetime = -time.Minute }), keys.ecdsa, algES256},
		{"ShouldRefuseALifetimeBelowASecond", with(func(c *AssertionClaims) { c.Lifetime = time.Second - 1 }), keys.ecdsa, algES256},
		{"ShouldRefuseAClaimWhichCannotBeEncoded", extra("secret", make(chan int)), keys.ecdsa, algES256},
		{"ShouldRefuseAClaimWhichCannotBeEncodedWithASigner", extra("secret", make(chan int)), cryptosigner.Opaque(keys.ecdsa), algES256},
		{"ShouldRefuseAnInvalidNumber", extra("n", json.Number("secret")), keys.ecdsa, algES256},
		{"ShouldRefuseANumberWhichIsMoreThanANumber", extra("n", json.Number(`1,"iss":2`)), keys.ecdsa, algES256},
		{"ShouldRefuseAnInvalidNotBefore", extra(claimNotBefore, "tomorrow"), keys.ecdsa, algES256},
		{"ShouldRefuseAnInvalidNotBeforeWithASigner", extra(claimNotBefore, "tomorrow"), cryptosigner.Opaque(keys.ecdsa), algES256},
		{"ShouldRefuseHS256", valid, []byte(testAuthSecret), algHS256},
		{"ShouldRefuseHS384", valid, []byte(testAuthSecret), algHS384},
		{"ShouldRefuseHS512", valid, []byte(testAuthSecret), algHS512},
		{"ShouldRefuseNone", valid, keys.rsa, algNone},
		{"ShouldRefuseNoAlgorithm", valid, keys.rsa, ""},
		{"ShouldRefuseAnECKeyWithRS256", valid, keys.ecdsa, algRS256},
		{"ShouldRefuseAnECKeyOfAnotherCurve", valid, keys.ecdsa, algES384},
		{"ShouldRefuseAJWKOfAnotherCurve", valid, &jose.JSONWebKey{Key: keys.ecdsa}, algES512},
		{"ShouldRefuseASignerOfAnotherCurve", valid, cryptosigner.Opaque(keys.ecdsa), algES384},
		{"ShouldRefuseAPublicKey", valid, keys.ecdsa.Public(), algES256},
		{"ShouldRefuseANilKey", valid, nil, algES256},
		{"ShouldRefuseTheClaim_iss", extra(paramIssuer, "1"), keys.ecdsa, algES256},
		{"ShouldRefuseTheClaim_sub", extra(ClaimSubject, "1"), keys.ecdsa, algES256},
		{"ShouldRefuseTheClaim_aud", extra(claimAudience, "1"), keys.ecdsa, algES256},
		{"ShouldRefuseTheClaim_exp", extra(claimExpiry, 1), keys.ecdsa, algES256},
		{"ShouldRefuseTheClaim_iat", extra(claimIssuedAt, 1), keys.ecdsa, algES256},
		{"ShouldRefuseTheClaim_jti", extra(claimID, "1"), keys.ecdsa, algES256},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newClient(t, nil)

			assertion, err := client.SignAssertion(tc.claims, tc.key, tc.alg, "kid")

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.NotErrorIs(t, err, ErrConfigInvalid)
			assert.Empty(t, assertion)
			assert.NotContains(t, err.Error(), testAuthSecret)
		})
	}

	for name, claims := range map[string]AssertionClaims{
		"Subject":     with(func(c *AssertionClaims) { c.Subject = "private\xff" }),
		"Issuer":      with(func(c *AssertionClaims) { c.Issuer = "private\xff" }),
		"Audience":    with(func(c *AssertionClaims) { c.Audience = "private\xff" }),
		"Extra":       extra("claim", "private\xff"),
		"NestedExtra": extra("claim", []any{map[string]any{"a": "private\xff"}}),
		"ExtraKey":    extra("claim", map[string]any{"private\xff": 1}),
		"ExtraName":   extra("private\xff", 1),
	} {
		testCases := []struct {
			name string
			key  any
		}{{name: "Key", key: keys.ecdsa}, {name: "Signer", key: cryptosigner.Opaque(keys.ecdsa)}}

		for _, tc := range testCases {
			t.Run("ShouldNotQuoteInvalidUTF8_"+name+"_"+tc.name, func(t *testing.T) {
				client, _ := newClient(t, nil)

				assertion, err := client.SignAssertion(claims, tc.key, algES256, "kid")

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.NotContains(t, err.Error(), "private\\xff")
				assert.NotContains(t, err.Error(), "private\xff")
				assert.NotContains(t, err.Error(), `"private`)
				assert.Empty(t, assertion)
			})
		}
	}

	t.Run("ShouldReturnTheFailureOfASigner", func(t *testing.T) {
		client, _ := newClient(t, nil)

		for _, key := range []any{
			failingSigner{cryptosigner.Opaque(keys.ecdsa)},
			jose.JSONWebKey{Key: failingSigner{cryptosigner.Opaque(keys.ecdsa)}},
		} {
			assertion, err := client.SignAssertion(valid, key, algES256, "hsm")

			require.ErrorIs(t, err, assert.AnError)
			assert.NotErrorIs(t, err, ErrOptionInvalid)
			assert.NotErrorIs(t, err, ErrConfigInvalid)
			assert.Empty(t, assertion)
		}
	})

	t.Run("ShouldFailWhenRandomnessFails", func(t *testing.T) {
		client, _ := newClient(t, func(c *Config) { c.Rand = iotest.ErrReader(assert.AnError) })

		assertion, err := client.SignAssertion(valid, keys.ecdsa, algES256, "")

		require.ErrorIs(t, err, assert.AnError)
		assert.Empty(t, assertion)
	})
}

func parseSigned(t *testing.T, assertion string, alg SigningAlg, key any) (header jose.Header, claims map[string]any) {
	t.Helper()

	token, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	require.NoError(t, err)
	require.Len(t, token.Headers, 1)
	require.NoError(t, token.Claims(key, &claims))

	return token.Headers[0], claims
}
