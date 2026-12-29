// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	jsonv1 "encoding/json"
	jsonv2 "encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestClientMetadataJSON(t *testing.T) {
	testCases := []struct {
		name     string
		have     ClientMetadata
		expected string
	}{
		{name: "ShouldWriteNothingWhichIsEmpty", expected: `{}`},
		{
			name:     "ShouldWriteZeroMaxAgeAndTrue",
			have:     ClientMetadata{DefaultMaxAge: new(int64(0)), RequireAuthTime: true},
			expected: `{"default_max_age":0,"require_auth_time":true}`,
		},
		// RFC 7591 Section 3.1.
		{
			name: "ShouldWriteTheExampleOfTheSpecification",
			have: ClientMetadata{
				RedirectURIs:            []string{"https://client.example.org/callback", "https://client.example.org/callback2"},
				ClientName:              "My Example Client",
				TokenEndpointAuthMethod: methodClientSecretBasic,
				LogoURI:                 "https://client.example.org/logo.png",
				JWKSURI:                 "https://client.example.org/my_public_keys.jwks",
				Extra:                   map[string]any{"client_name#ja-Jpan-JP": "\u30AF\u30E9\u30A4\u30A2\u30F3\u30C8\u540D", "example_extension_parameter": "example_value"},
			},
			expected: `{
				"redirect_uris": ["https://client.example.org/callback", "https://client.example.org/callback2"],
				"client_name": "My Example Client",
				"client_name#ja-Jpan-JP": "\u30AF\u30E9\u30A4\u30A2\u30F3\u30C8\u540D",
				"token_endpoint_auth_method": "client_secret_basic",
				"logo_uri": "https://client.example.org/logo.png",
				"jwks_uri": "https://client.example.org/my_public_keys.jwks",
				"example_extension_parameter": "example_value"
			}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, codec := range []struct {
				marshal   func(any) ([]byte, error)
				unmarshal func([]byte, any) error
			}{
				{jsonv1.Marshal, jsonv1.Unmarshal},
				{func(v any) ([]byte, error) { return jsonv2.Marshal(v) }, func(data []byte, v any) error { return jsonv2.Unmarshal(data, v) }},
			} {
				data, err := codec.marshal(tc.have)
				require.NoError(t, err)
				assert.JSONEq(t, tc.expected, string(data))

				var actual ClientMetadata

				require.NoError(t, codec.unmarshal(data, &actual))
				assert.Equal(t, tc.have, actual)
			}
		})
	}
}

func TestClientMetadataShouldRefuseAKnownMemberInExtra(t *testing.T) {
	_, err := ClientMetadata{Extra: map[string]any{"client_name": "other"}}.MarshalJSON()

	require.ErrorIs(t, err, ErrConfigInvalid)
}

func TestClientMetadataShouldRefuseAMemberOfTheWrongType(t *testing.T) {
	for _, data := range []string{`{"client_name":1}`, `{"redirect_uris":"https://app.example.com"}`, `{"require_auth_time":"true"}`, `[]`} {
		assert.Error(t, jsonv2.Unmarshal([]byte(data), new(ClientMetadata)), data)
	}
}

func TestClientMetadataDecode(t *testing.T) {
	metadata := ClientMetadata{ClientName: "App", Extra: map[string]any{"tenant_id": "a", "limit": float64(5)}}

	var actual struct {
		Name   string `json:"client_name"`
		Tenant string `json:"tenant_id"`
		Limit  int    `json:"limit"`
	}

	require.NoError(t, metadata.Decode(&actual))
	assert.Equal(t, "App", actual.Name)
	assert.Equal(t, "a", actual.Tenant)
	assert.Equal(t, 5, actual.Limit)

	var wrong struct {
		Tenant int `json:"tenant_id"`
	}

	err := metadata.Decode(&wrong)
	require.ErrorIs(t, err, ErrResponseInvalid)
	assert.NotContains(t, err.Error(), "tenant")
}

func TestClientMetadataCheck(t *testing.T) {
	keys := newTestKeys(t)

	set := func(key any) *jose.JSONWebKeySet {
		return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: "a"}}}
	}

	testCases := []struct {
		name   string
		have   ClientMetadata
		config RegistrationConfig
		err    error
	}{
		{name: "ShouldAcceptNothing"},
		{name: "ShouldAcceptAPublicKey", have: ClientMetadata{JWKS: set(keys.rsa.Public())}},
		{name: "ShouldAcceptALoopbackRedirect", have: ClientMetadata{RedirectURIs: []string{"http://127.0.0.1/cb"}}},
		{name: "ShouldAcceptAPrivateScheme", have: ClientMetadata{RedirectURIs: []string{"com.example.app:/cb"}}},
		{name: "ShouldAcceptAnInsecureRedirectWhenAllowed", have: ClientMetadata{RedirectURIs: []string{"http://app.example.com/cb"}}, config: RegistrationConfig{AllowInsecureRedirectURI: true}},
		{name: "ShouldAcceptALoopbackKeysURLWhenAllowed", have: ClientMetadata{JWKSURI: "http://localhost/jwks"}, config: RegistrationConfig{AllowInsecureLoopback: true}},
		{name: "ShouldRefuseAnInsecureRedirect", have: ClientMetadata{RedirectURIs: []string{"https://app.example.com/cb", "http://app.example.com/cb"}}, err: ErrConfigInvalid},
		{name: "ShouldRefuseARedirectWithAFragment", have: ClientMetadata{RedirectURIs: []string{"https://app.example.com/cb#a"}}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAPrivateKey", have: ClientMetadata{JWKS: set(keys.rsa)}, err: ErrConfigInvalid},
		{name: "ShouldRefuseASymmetricKey", have: ClientMetadata{JWKS: set([]byte("secret"))}, err: ErrConfigInvalid},
		{name: "ShouldRefuseBothKindsOfKeys", have: ClientMetadata{JWKS: set(keys.rsa.Public()), JWKSURI: "https://app.example.com/jwks"}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAnInsecureKeysURL", have: ClientMetadata{JWKSURI: "http://app.example.com/jwks"}, err: ErrURLInsecure},
		{name: "ShouldRefuseAnInsecureSectorURL", have: ClientMetadata{SectorIdentifierURI: "http://app.example.com/sector"}, err: ErrURLInsecure},
		{name: "ShouldRefuseAnInsecureInitiationURL", have: ClientMetadata{InitiateLoginURI: "http://app.example.com/login"}, err: ErrURLInsecure},
		{name: "ShouldRefuseAnInsecureRequestURI", have: ClientMetadata{RequestURIs: []string{"http://app.example.com/request"}}, err: ErrURLInsecure},
		{name: "ShouldRefuseNoneForIDTokens", have: ClientMetadata{IDTokenSignedResponseAlg: algNone}, err: ErrConfigInvalid},
		{name: "ShouldAcceptNoneForRequestObjectsWhenAllowed", have: ClientMetadata{RequestObjectSigningAlg: algNone}, config: RegistrationConfig{AllowUnsignedRequestObjects: true}},
		{name: "ShouldRefuseNoneForIDTokensWhenAllowedForRequestObjects", have: ClientMetadata{IDTokenSignedResponseAlg: algNone}, config: RegistrationConfig{AllowUnsignedRequestObjects: true}, err: ErrConfigInvalid},
		{name: "ShouldRefuseNoneWhenRequestsMustBeSigned", have: ClientMetadata{RequestObjectSigningAlg: algNone, RequireSignedRequestObject: true}, config: RegistrationConfig{AllowUnsignedRequestObjects: true}, err: ErrConfigInvalid},
		{name: "ShouldRefuseNoneForRequestObjects", have: ClientMetadata{RequestObjectSigningAlg: algNone}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAnEncWithoutAnAlg", have: ClientMetadata{UserInfoEncryptedResponseEnc: ContentEncryptionAlgA256GCM}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAMemberOfTheServerInExtra", have: ClientMetadata{Extra: map[string]any{paramClientID: "a"}}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAKnownMemberInExtra", have: ClientMetadata{Extra: map[string]any{"scope": "a"}}, err: ErrConfigInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, tc.have.check(tc.config), tc.err)
		})
	}
}
