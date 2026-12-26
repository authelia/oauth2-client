// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/cryptosigner"
	"authelia.com/provider/jose/jwt"
)

func TestClientSecretBasic(t *testing.T) {
	testCases := []struct {
		name     string
		id       string
		secret   string
		expected string
	}{
		{"ShouldSendPlainCredentials", "client", "secret", "client:secret"},
		{"ShouldEncodeCredentialsBeforeBase64", "a:b", "p%/ ü", "a%3Ab:p%25%2F+%C3%BC"},
		{"ShouldSendTheCredentialsOfTheExampleOfRFC6749", "s6BhdRkqt3", "7Fjfp0ZBr1KtDRbnfVdmIw", "s6BhdRkqt3:7Fjfp0ZBr1KtDRbnfVdmIw"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth := ClientSecretBasic(tc.secret)
			req := newTestAuthRequest(tc.id)

			require.NoError(t, auth.Authenticate(t.Context(), req))

			value, found := strings.CutPrefix(req.Header.Get(headerAuthorization), "Basic ")
			require.True(t, found)

			decoded, err := base64.StdEncoding.DecodeString(value)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, string(decoded))
			assert.Empty(t, req.Form)
			assert.Equal(t, []string{methodClientSecretBasic}, auth.Methods())
			assert.Empty(t, auth.SigningAlg())
		})
	}
}

func TestClientSecretPost(t *testing.T) {
	t.Run("ShouldSendTheSecretInTheForm", func(t *testing.T) {
		auth := ClientSecretPost("p%/ ü")
		req := newTestAuthRequest("a:b")

		require.NoError(t, auth.Authenticate(t.Context(), req))

		assert.Equal(t, url.Values{paramClientID: {"a:b"}, paramClientSecret: {"p%/ ü"}}, req.Form)
		assert.Empty(t, req.Header)
		assert.Equal(t, []string{methodClientSecretPost}, auth.Methods())
		assert.Empty(t, auth.SigningAlg())
	})
}

func TestNoClientSecret(t *testing.T) {
	t.Run("ShouldSendOnlyTheClientID", func(t *testing.T) {
		auth := NoClientSecret()
		req := newTestAuthRequest(testClientID)

		require.NoError(t, auth.Authenticate(t.Context(), req))

		assert.Equal(t, url.Values{paramClientID: {testClientID}}, req.Form)
		assert.Empty(t, req.Header)
		assert.Equal(t, []string{methodNone}, auth.Methods())
		assert.Empty(t, auth.SigningAlg())
	})
}

func TestClientSecretTryBoth(t *testing.T) {
	t.Run("ShouldAuthenticateWithBasicFirst", func(t *testing.T) {
		auth := ClientSecretTryBoth("secret")
		req, expected := newTestAuthRequest(testClientID), newTestAuthRequest(testClientID)

		require.NoError(t, auth.Authenticate(t.Context(), req))
		require.NoError(t, ClientSecretBasic("secret").Authenticate(t.Context(), expected))

		assert.Equal(t, expected.Header, req.Header)
		assert.Empty(t, req.Form)
		assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost}, auth.Methods())
		assert.Empty(t, auth.SigningAlg())
	})

	t.Run("ShouldOfferBasicThenPostAsCandidates", func(t *testing.T) {
		auth, ok := ClientSecretTryBoth("secret").(interface{ candidates() []ClientAuth })
		require.True(t, ok)

		assert.Equal(t, []ClientAuth{ClientSecretBasic("secret"), ClientSecretPost("secret")}, auth.candidates())
	})
}

func TestAssertion(t *testing.T) {
	keys := newTestKeys(t)

	privateKey := func(key any, alg SigningAlg, kid string) func() (ClientAuth, error) {
		return func() (ClientAuth, error) { return PrivateKeyJWT(key, alg, kid) }
	}

	secretKey := func(alg SigningAlg) func() (ClientAuth, error) {
		return func() (ClientAuth, error) { return ClientSecretJWT(testAuthSecret, alg) }
	}

	testCases := []struct {
		name   string
		new    func() (ClientAuth, error)
		method string
		alg    SigningAlg
		kid    string
		verify any
	}{
		{"ShouldSignWithHS256", secretKey(algHS256), methodClientSecretJWT, algHS256, "", []byte(testAuthSecret)},
		{"ShouldSignWithHS384", secretKey(algHS384), methodClientSecretJWT, algHS384, "", []byte(testAuthSecret)},
		{"ShouldSignWithHS512", secretKey(algHS512), methodClientSecretJWT, algHS512, "", []byte(testAuthSecret)},
		{"ShouldSignWithRS256", privateKey(keys.rsa, algRS256, "rsa"), methodPrivateKeyJWT, algRS256, "rsa", keys.rsa.Public()},
		{"ShouldSignWithES256", privateKey(keys.ecdsa, algES256, "ec"), methodPrivateKeyJWT, algES256, "ec", keys.ecdsa.Public()},
		{"ShouldSignWithEdDSA", privateKey(keys.ed25519, algEdDSA, "ed"), methodPrivateKeyJWT, algEdDSA, "ed", keys.ed25519.Public()},
		{"ShouldSignWithAnOpaqueSigner", privateKey(cryptosigner.Opaque(keys.ecdsa), algES256, "hsm"), methodPrivateKeyJWT, algES256, "hsm", keys.ecdsa.Public()},
		{"ShouldOmitAnEmptyKeyID", privateKey(keys.ecdsa, algES256, ""), methodPrivateKeyJWT, algES256, "", keys.ecdsa.Public()},
		{"ShouldUseTheKeyIDOfAJWK", privateKey(jose.JSONWebKey{Key: keys.ecdsa, KeyID: "jwk"}, algES256, ""), methodPrivateKeyJWT, algES256, "jwk", keys.ecdsa.Public()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := tc.new()
			require.NoError(t, err)

			assert.Equal(t, []string{tc.method}, auth.Methods())
			assert.Equal(t, tc.alg, auth.SigningAlg())

			ids := make([]string, 0, 2)

			for range 2 {
				req := newTestAuthRequest(testClientID)

				require.NoError(t, auth.Authenticate(t.Context(), req))

				assert.Empty(t, req.Header)
				assert.Len(t, req.Form, 3)
				assert.Equal(t, testClientID, req.Form.Get(paramClientID))
				assert.Equal(t, assertionType, req.Form.Get(paramClientAssertionType))

				header, claims := parseAssertion(t, req.Form, tc.alg, tc.verify)

				assert.Equal(t, string(tc.alg), header.Algorithm)
				assert.Equal(t, tc.kid, header.KeyID)
				assert.Nil(t, header.JSONWebKey)
				assert.Empty(t, header.Nonce)
				assert.Equal(t, map[jose.HeaderKey]any{jose.HeaderType: "client-authentication+jwt"}, header.ExtraHeaders)

				id, ok := claims[claimID].(string)
				require.True(t, ok)

				decoded, err := base64.RawURLEncoding.DecodeString(id)
				require.NoError(t, err)
				assert.Len(t, decoded, 32)

				ids = append(ids, id)

				delete(claims, claimID)

				assert.Equal(t, map[string]any{
					claimIssuer:   testClientID,
					ClaimSubject:  testClientID,
					claimAudience: testIssuer,
					claimIssuedAt: float64(testNow.Unix()),
					claimExpiry:   float64(testNow.Unix() + 60),
				}, claims)
			}

			assert.NotEqual(t, ids[0], ids[1])
		})
	}

	t.Run("ShouldTakeTheIDFromTheRequestRandomness", func(t *testing.T) {
		auth, err := ClientSecretJWT(testAuthSecret, algHS256)
		require.NoError(t, err)

		req := newTestAuthRequest(testClientID)
		req.Rand = bytes.NewReader(bytes.Repeat([]byte{0xfb}, 32))

		require.NoError(t, auth.Authenticate(t.Context(), req))

		_, claims := parseAssertion(t, req.Form, algHS256, []byte(testAuthSecret))

		assert.Equal(t, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)), claims[claimID])
	})

	t.Run("ShouldFailWhenRandomnessFails", func(t *testing.T) {
		auth, err := ClientSecretJWT(testAuthSecret, algHS256)
		require.NoError(t, err)

		req := newTestAuthRequest(testClientID)
		req.Rand = iotest.ErrReader(assert.AnError)

		require.ErrorIs(t, auth.Authenticate(t.Context(), req), assert.AnError)
		assert.Empty(t, req.Form)
	})

	t.Run("ShouldFailWhenTheSignerFails", func(t *testing.T) {
		auth, err := PrivateKeyJWT(failingSigner{cryptosigner.Opaque(keys.ecdsa)}, algES256, "hsm")
		require.NoError(t, err)

		req := newTestAuthRequest(testClientID)

		require.ErrorIs(t, auth.Authenticate(t.Context(), req), assert.AnError)
		assert.Empty(t, req.Form)
	})
}

func TestAssertionConstructors(t *testing.T) {
	keys := newTestKeys(t)

	secretKey := func(secret string, alg SigningAlg) func() (ClientAuth, error) {
		return func() (ClientAuth, error) { return ClientSecretJWT(secret, alg) }
	}

	privateKey := func(key any, alg SigningAlg) func() (ClientAuth, error) {
		return func() (ClientAuth, error) { return PrivateKeyJWT(key, alg, "kid") }
	}

	testCases := []struct {
		name string
		new  func() (ClientAuth, error)
	}{
		{"ShouldRefuseAShortSecretForHS256", secretKey(testAuthSecret[:31], algHS256)},
		{"ShouldRefuseAShortSecretForHS384", secretKey(testAuthSecret[:47], algHS384)},
		{"ShouldRefuseAShortSecretForHS512", secretKey(testAuthSecret[:63], algHS512)},
		{"ShouldRefuseASecretWithAnAsymmetricAlgorithm", secretKey(testAuthSecret, algRS256)},
		{"ShouldRefuseASecretWithNone", secretKey(testAuthSecret, methodNone)},
		{"ShouldRefuseAKeyWithNone", privateKey(keys.rsa, methodNone)},
		{"ShouldRefuseAKeyWithHS256", privateKey([]byte(testAuthSecret), algHS256)},
		{"ShouldRefuseAKeyWithHS384", privateKey([]byte(testAuthSecret), algHS384)},
		{"ShouldRefuseAKeyWithHS512", privateKey([]byte(testAuthSecret), algHS512)},
		{"ShouldRefuseAnECKeyWithRS256", privateKey(keys.ecdsa, algRS256)},
		{"ShouldRefuseAnECKeyOfAnotherCurve", privateKey(keys.ecdsa, algES384)},
		{"ShouldRefuseAJWKOfAnotherCurve", privateKey(jose.JSONWebKey{Key: keys.ecdsa}, algES512)},
		{"ShouldRefuseAJWKPointerOfAnotherCurve", privateKey(&jose.JSONWebKey{Key: keys.ecdsa}, algES384)},
		{"ShouldRefuseAPublicKey", privateKey(keys.ecdsa.Public(), algES256)},
		{"ShouldRefuseANilKey", privateKey(nil, algES256)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := tc.new()

			require.ErrorIs(t, err, ErrConfigInvalid)
			assert.Nil(t, auth)
			assert.NotContains(t, err.Error(), testAuthSecret[:31])
		})
	}
}

func TestPrivateKeyJWTShouldNotUseAnOpaqueSigner(t *testing.T) {
	signer := failingSigner{cryptosigner.Opaque(newTestKeys(t).ecdsa)}

	testCases := []struct {
		name string
		key  any
	}{
		{name: "ShouldAcceptASigner", key: signer},
		{name: "ShouldAcceptASignerInAJWK", key: jose.JSONWebKey{Key: signer}},
		{name: "ShouldAcceptASignerInAPointer", key: &jose.JSONWebKey{Key: signer}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := PrivateKeyJWT(tc.key, algES256, "kid")
			require.NoError(t, err)

			require.ErrorIs(t, auth.Authenticate(t.Context(), newTestAuthRequest(testClientID)), assert.AnError)
		})
	}
}

func TestTokenEndpointAudience(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name   string
		new    func() (ClientAuth, error)
		alg    SigningAlg
		verify any
	}{
		{
			"ShouldApplyToClientSecretJWT",
			func() (ClientAuth, error) {
				return ClientSecretJWT(testAuthSecret, algHS256, WithTokenEndpointAudience())
			},
			algHS256,
			[]byte(testAuthSecret),
		},
		{
			"ShouldApplyToPrivateKeyJWT",
			func() (ClientAuth, error) {
				return PrivateKeyJWT(keys.ecdsa, algES256, "ec", WithTokenEndpointAudience())
			},
			algES256,
			keys.ecdsa.Public(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := tc.new()
			require.NoError(t, err)

			req := newTestAuthRequest(testClientID)

			require.NoError(t, auth.Authenticate(t.Context(), req))

			header, claims := parseAssertion(t, req.Form, tc.alg, tc.verify)

			assert.Equal(t, testTokenEndpoint, claims[claimAudience])
			assert.Equal(t, "JWT", header.ExtraHeaders[jose.HeaderType])
		})
	}
}

func TestClientAuthSecretRedaction(t *testing.T) {
	keys := newTestKeys(t)

	secretJWT, err := ClientSecretJWT(testAuthSecret, algHS256)
	require.NoError(t, err)

	privateJWT, err := PrivateKeyJWT(keys.ed25519, algEdDSA, "ed")
	require.NoError(t, err)

	testCases := []struct {
		name string
		auth ClientAuth
	}{
		{"ShouldRedactClientSecretBasic", ClientSecretBasic(testAuthSecret)},
		{"ShouldRedactClientSecretPost", ClientSecretPost(testAuthSecret)},
		{"ShouldRedactClientSecretTryBoth", ClientSecretTryBoth(testAuthSecret)},
		{"ShouldRedactClientSecretJWT", secretJWT},
		{"ShouldRedactPrivateKeyJWT", privateJWT},
	}

	leaks := []string{
		testAuthSecret,
		fmt.Sprintf("%x", testAuthSecret),
		fmt.Sprintf("%d", []byte(testAuthSecret))[1:20],
		fmt.Sprintf("%d", keys.ed25519.Seed())[1:20],
		fmt.Sprintf("%#v", keys.ed25519.Seed())[7:30],
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			holder := struct{ auth ClientAuth }{tc.auth}

			for _, value := range []any{tc.auth, holder, &holder} {
				for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
					output := fmt.Sprintf(format, value)

					for _, leak := range leaks {
						assert.NotContains(t, output, leak, format)
					}
				}
			}
		})
	}
}

func TestClientAuthShouldRedactFromLogs(t *testing.T) {
	secretJWT, err := ClientSecretJWT(testAuthSecret, algHS256)
	require.NoError(t, err)

	privateKeyJWT, err := PrivateKeyJWT(newTestKeys(t).ecdsa, algES256, "secret-key-id")
	require.NoError(t, err)

	testCases := []struct {
		name string
		auth ClientAuth
	}{
		{"ShouldRedactClientSecretBasic", ClientSecretBasic(testAuthSecret)},
		{"ShouldRedactClientSecretPost", ClientSecretPost(testAuthSecret)},
		{"ShouldRedactClientSecretTryBoth", ClientSecretTryBoth(testAuthSecret)},
		{"ShouldRedactClientSecretJWT", secretJWT},
		{"ShouldRedactPrivateKeyJWT", privateKeyJWT},
	}

	for _, tc := range testCases {
		for name, output := range logged(tc.auth) {
			t.Run(tc.name+name, func(t *testing.T) {
				assert.NotContains(t, output, testAuthSecret)
				assert.NotContains(t, output, "secret-key-id")
				assert.Contains(t, output, "[REDACTED]")
			})
		}
	}
}

func TestAuthRequestShouldRedact(t *testing.T) {
	request := newTestAuthRequest("visible-client")
	request.Header.Set(headerAuthorization, "Basic secret-header")
	request.Form.Set(paramClientSecret, "secret-form")

	outputs := logged(request)

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%f", "%10.2v"} {
		for name, value := range map[string]any{"Value": *request, "Pointer": request, "Slice": []AuthRequest{*request}} {
			outputs[format+name] = fmt.Sprintf(format, value)
		}
	}

	for name, output := range outputs {
		t.Run(name, func(t *testing.T) {
			assert.NotContains(t, output, "secret")
			assert.NotContains(t, output, "Authorization")
			assert.NotContains(t, strings.ToLower(output), "736563726574")
			assert.Contains(t, output, "visible-client")
			assert.Contains(t, output, testIssuer)
			assert.Contains(t, output, testTokenEndpoint)
		})
	}
}

func newTestAuthRequest(clientID string) *AuthRequest {
	return &AuthRequest{
		ClientID:      clientID,
		Issuer:        testIssuer,
		TokenEndpoint: testTokenEndpoint,
		Now:           testNow,
		Rand:          rand.Reader,
		Header:        http.Header{},
		Form:          url.Values{},
	}
}

func parseAssertion(t *testing.T, form url.Values, alg SigningAlg, key any) (header jose.Header, claims map[string]any) {
	t.Helper()

	token, err := jwt.ParseSigned(form.Get(paramClientAssertion), []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	require.NoError(t, err)
	require.Len(t, token.Headers, 1)
	require.NoError(t, token.Claims(key, &claims))

	return token.Headers[0], claims
}

type failingSigner struct{ jose.OpaqueSigner }

func (failingSigner) SignPayload([]byte, jose.SignatureAlgorithm) ([]byte, error) {
	return nil, assert.AnError
}

func logged(value any) map[string]string {
	reflected := reflect.ValueOf(value)
	if reflected.Kind() == reflect.Pointer {
		reflected = reflected.Elem()
	}

	pointer := reflect.New(reflected.Type())
	pointer.Elem().Set(reflected)

	outputs := map[string]string{}

	for kind, subject := range map[string]any{"Value": reflected.Interface(), "Pointer": pointer.Interface()} {
		var jsonOutput, textOutput bytes.Buffer

		slog.New(slog.NewJSONHandler(&jsonOutput, nil)).Info("message", "subject", subject)
		slog.New(slog.NewTextHandler(&textOutput, nil)).Info("message", "subject", subject)

		outputs["JSON"+kind], outputs["Text"+kind] = jsonOutput.String(), textOutput.String()
	}

	return outputs
}
