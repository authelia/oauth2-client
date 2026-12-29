// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestRegister(t *testing.T) {
	test := newRegistrationTest(t)

	// OpenID Connect Dynamic Client Registration 1.0 Section 3.2.
	test.respond(http.StatusCreated, `{
		"client_id": "s6BhdRkqt3",
		"client_secret": "ZJYCqe3GGRvdrudKyZS0XhGv_Z45DuKhCUk0gBR1vZk",
		"client_secret_expires_at": 1577858400,
		"registration_access_token": "this.is.an.access.token.value.ffx83",
		"registration_client_uri": "https://server.example.com/connect/register?client_id=s6BhdRkqt3",
		"token_endpoint_auth_method": "client_secret_basic",
		"application_type": "web",
		"redirect_uris": ["https://client.example.org/callback", "https://client.example.org/callback2"],
		"client_name": "My Example",
		"client_name#ja-Jpan-JP": "クライアント名",
		"logo_uri": "https://client.example.org/logo.png",
		"subject_type": "pairwise",
		"sector_identifier_uri": "https://other.example.net/file_of_redirect_uris.json",
		"jwks_uri": "https://client.example.org/my_public_keys.jwks",
		"userinfo_encrypted_response_alg": "RSA-OAEP-256",
		"userinfo_encrypted_response_enc": "A128CBC-HS256",
		"contacts": ["ve7jtb@example.org", "mary@example.org"],
		"request_uris": ["https://client.example.org/rf.txt#qpXaRLh_n93TTR9F252ValdatUQvQiJi5BDub2BeznA"]
	}`)

	registration, err := Register(t.Context(), test.config(), ClientMetadata{
		RedirectURIs: []string{"https://client.example.org/callback2", "https://client.example.org/callback"}, ClientName: "Mine",
	}, WithInitialAccessToken("initial"))
	require.NoError(t, err)

	assert.Equal(t, &Registration{
		Issuer:                  test.provider.URL,
		ClientID:                "s6BhdRkqt3",
		ClientSecret:            "ZJYCqe3GGRvdrudKyZS0XhGv_Z45DuKhCUk0gBR1vZk",
		ClientSecretExpiresAt:   time.Unix(1577858400, 0).UTC(),
		RegistrationAccessToken: "this.is.an.access.token.value.ffx83",
		RegistrationClientURI:   "https://server.example.com/connect/register?client_id=s6BhdRkqt3",
		Metadata: ClientMetadata{
			TokenEndpointAuthMethod: methodClientSecretBasic, ApplicationType: "web",
			RedirectURIs: []string{"https://client.example.org/callback", "https://client.example.org/callback2"},
			ClientName:   "My Example", LogoURI: "https://client.example.org/logo.png", SubjectType: "pairwise",
			SectorIdentifierURI:          "https://other.example.net/file_of_redirect_uris.json",
			JWKSURI:                      "https://client.example.org/my_public_keys.jwks",
			UserInfoEncryptedResponseAlg: KeyManagementAlgRSAOAEP256, UserInfoEncryptedResponseEnc: ContentEncryptionAlgA128CBCHS256,
			Contacts:    []string{"ve7jtb@example.org", "mary@example.org"},
			RequestURIs: []string{"https://client.example.org/rf.txt#qpXaRLh_n93TTR9F252ValdatUQvQiJi5BDub2BeznA"},
			Extra:       map[string]any{"client_name#ja-Jpan-JP": "クライアント名"},
		},
		Replaced: []string{"client_name"},
	}, registration)

	require.Len(t, test.requests, 1)
	assert.Equal(t, http.MethodPost, test.requests[0].method)
	assert.Equal(t, contentTypeJSON, test.requests[0].header.Get(headerContentType))
	assert.Equal(t, "Bearer initial", test.requests[0].header.Get(headerAuthorization))
	assert.JSONEq(t, `{"redirect_uris":["https://client.example.org/callback2","https://client.example.org/callback"],"client_name":"Mine"}`, test.requests[0].body)

	data, err := jsonv2.Marshal(registration)
	require.NoError(t, err)

	var stored *Registration

	require.NoError(t, jsonv2.Unmarshal(data, &stored))
	assert.Equal(t, registration, stored)
}

func TestRegisterResponses(t *testing.T) {
	testCases := []struct {
		name   string
		status int
		have   string
		code   string
		err    error
	}{
		{name: "ShouldAcceptOnlyAClientID", status: http.StatusCreated, have: `{"client_id":"a"}`},
		{name: "ShouldAcceptStatusOK", status: http.StatusOK, have: `{"client_id":"a","client_secret":null,"error":null}`},
		{name: "ShouldAcceptASecretWhichDoesNotExpire", status: http.StatusCreated, have: `{"client_id":"a","client_secret":"b","client_secret_expires_at":0}`},
		// RFC 7591 Section 3.2.2.
		{name: "ShouldReturnTheErrorOfTheServer", status: http.StatusBadRequest, have: `{"error":"invalid_redirect_uri","error_description":"The redirection URI is not allowed."}`, code: "invalid_redirect_uri"},
		{name: "ShouldReturnAnErrorWithASuccess", status: http.StatusCreated, have: `{"client_id":"a","error":"invalid_client_metadata"}`, code: "invalid_client_metadata"},
		{name: "ShouldRefuseAnotherSuccess", status: http.StatusAccepted, have: `{"client_id":"a"}`, code: "-"},
		{name: "ShouldRefuseNoClientID", status: http.StatusCreated, have: `{"client_secret":"b"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAClientIDWhichIsNotAString", status: http.StatusCreated, have: `{"client_id":1}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseASecretWhichIsNotAString", status: http.StatusCreated, have: `{"client_id":"a","client_secret":{}}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAnExpiryWhichIsNotANumber", status: http.StatusCreated, have: `{"client_id":"a","client_secret_expires_at":"soon"}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseMetadataOfTheWrongType", status: http.StatusCreated, have: `{"client_id":"a","client_name":1}`, err: ErrResponseInvalid},
		{name: "ShouldRefuseAnInsecureConfigurationURL", status: http.StatusCreated, have: `{"client_id":"a","registration_client_uri":"http://idp.example.com/a"}`, err: ErrURLInsecure},
		{name: "ShouldRefuseAPage", status: http.StatusCreated, have: `<html>`, err: ErrResponseInvalid},
		{name: "ShouldRefuseARepeatedMember", status: http.StatusCreated, have: `{"client_id":"a","client_id":"b"}`, err: ErrResponseInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRegistrationTest(t)
			test.respond(tc.status, tc.have)

			registration, err := Register(t.Context(), test.config(), ClientMetadata{})

			assert.Empty(t, test.requests[0].header.Values(headerAuthorization))

			switch {
			case tc.code != "":
				serverError := &ServerError{}
				require.ErrorAs(t, err, &serverError)
				assert.Equal(t, EndpointRegistration, serverError.Endpoint)
				assert.Equal(t, tc.status, serverError.StatusCode)
				assert.Equal(t, strings.Trim(tc.code, "-"), serverError.Code)
				assert.Nil(t, registration)
			case tc.err != nil:
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, registration)
			default:
				require.NoError(t, err)
				assert.Equal(t, "a", registration.ClientID)
				assert.Zero(t, registration.ClientSecretExpiresAt)
				assert.Zero(t, registration.Metadata)
				assert.Empty(t, registration.Replaced)
			}
		})
	}
}

func TestRegisterShouldReadTheChallenge(t *testing.T) {
	test := newRegistrationTest(t)

	test.provider.handle(testRegistrationPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerWWWAuthenticate, `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, err := Register(t.Context(), test.config(), ClientMetadata{}, WithInitialAccessToken("secret-token"))

	serverError := &ServerError{}
	require.ErrorAs(t, err, &serverError)
	assert.Equal(t, "invalid_token", serverError.Code)
	assert.NotContains(t, err.Error(), "secret-token")
}

func TestRegisterShouldNotFollowARedirect(t *testing.T) {
	test, other := newRegistrationTest(t), newTLSTestServer(t, func(http.ResponseWriter, *http.Request) {})

	test.provider.handle(testRegistrationPath, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})

	_, err := Register(t.Context(), test.config(), ClientMetadata{}, WithInitialAccessToken("token"))

	require.ErrorIs(t, err, ErrRedirectRefused)
	assert.Zero(t, other.calls.Load())
}

func TestRegisterConfig(t *testing.T) {
	testCases := []struct {
		name     string
		config   func(*registrationTest, *RegistrationConfig)
		metadata ClientMetadata
		opts     []RegisterOption
		err      error
		sent     int
	}{
		{name: "ShouldDiscoverWithOpenID", sent: 1},
		{name: "ShouldDiscoverWithOAuth2", config: func(_ *registrationTest, c *RegistrationConfig) { c.Discovery = DiscoveryOAuth2 }, sent: 1},
		{name: "ShouldUseTheConfiguredEndpointWithoutDiscovery", config: func(test *registrationTest, c *RegistrationConfig) {
			c.Metadata.RegistrationEndpoint = test.provider.URL + testRegistrationPath
			test.provider.handle(wellKnownOpenID, http.NotFound)
		}, sent: 1},
		{name: "ShouldRefuseNoIssuer", config: func(_ *registrationTest, c *RegistrationConfig) { c.Issuer = "" }, err: ErrConfigInvalid},
		{name: "ShouldRefuseAnInsecureIssuer", config: func(_ *registrationTest, c *RegistrationConfig) { c.Issuer = "http://idp.example.com" }, err: ErrURLInsecure},
		{name: "ShouldRefuseAnUnknownDiscoveryMode", config: func(_ *registrationTest, c *RegistrationConfig) { c.Discovery = 99 }, err: ErrConfigInvalid},
		{name: "ShouldRefuseNoEndpointWithoutDiscovery", config: func(_ *registrationTest, c *RegistrationConfig) { c.Discovery = DiscoveryDisabled }, err: ErrEndpointMissing},
		{name: "ShouldRefuseAServerWithoutTheEndpoint", config: func(test *registrationTest, _ *RegistrationConfig) { serveMetadata(test.provider, nil) }, err: ErrEndpointMissing},
		{name: "ShouldRefuseAnInsecureEndpoint", config: func(test *registrationTest, _ *RegistrationConfig) {
			serveMetadata(test.provider, map[string]any{metadataRegistrationEndpoint: "http://idp.example.com/register"})
		}, err: ErrURLInsecure},
		{name: "ShouldRefuseAnotherIssuer", config: func(test *registrationTest, _ *RegistrationConfig) {
			serveMetadata(test.provider, map[string]any{metadataIssuer: "https://other.example.com"})
		}, err: ErrIssuerMismatch},
		{name: "ShouldRefuseInvalidMetadata", metadata: ClientMetadata{RedirectURIs: []string{"/cb"}}, err: ErrConfigInvalid},
		{name: "ShouldRefuseAnEmptyInitialAccessToken", opts: []RegisterOption{WithInitialAccessToken("")}, err: ErrOptionInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRegistrationTest(t)
			test.respond(http.StatusCreated, `{"client_id":"a"}`)

			config := test.config()
			if tc.config != nil {
				tc.config(test, &config)
			}

			_, err := Register(t.Context(), config, tc.metadata, tc.opts...)

			require.ErrorIs(t, err, tc.err)
			assert.Len(t, test.requests, tc.sent)
		})
	}
}

func TestRegisterReplaced(t *testing.T) {
	testCases := []struct {
		name     string
		have     ClientMetadata
		response string
		expected []string
	}{
		{name: "ShouldHaveNothingWhichIsTheSame", have: ClientMetadata{Scope: "openid email", GrantTypes: []string{"a", "b"}}, response: `"scope":"email openid","grant_types":["b","a"]`},
		{name: "ShouldHaveNothingWhichTheServerDidNotSend", have: ClientMetadata{ClientName: "a", GrantTypes: []string{"a"}}},
		{name: "ShouldHaveNothingWhichIsTheDefaultWhenAbsent", have: ClientMetadata{
			IDTokenSignedResponseAlg: SigningAlgRS256, AuthorizationSignedResponseAlg: SigningAlgRS256,
			IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP, IDTokenEncryptedResponseEnc: ContentEncryptionAlgA128CBCHS256,
		}, response: `"id_token_encrypted_response_alg":"RSA-OAEP"`},
		{name: "ShouldHaveNothingWithTheDefaultMethodWhichIsAbsent", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretBasic}},
		{name: "ShouldHaveAMethodWhichIsAbsent", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretJWT}, expected: []string{"token_endpoint_auth_method"}},
		{name: "ShouldHaveEverySigningAlgorithmWhichIsAbsent", have: ClientMetadata{
			IDTokenSignedResponseAlg: SigningAlgES256, AuthorizationSignedResponseAlg: SigningAlgES256, UserInfoSignedResponseAlg: SigningAlgRS256, IntrospectionSignedResponseAlg: SigningAlgRS256,
		}, expected: []string{"authorization_signed_response_alg", "id_token_signed_response_alg", "introspection_signed_response_alg", "userinfo_signed_response_alg"}},
		{name: "ShouldHaveEveryEncryptionWhichIsAbsent", have: ClientMetadata{
			IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP, AuthorizationEncryptedResponseAlg: KeyManagementAlgRSAOAEP,
			UserInfoEncryptedResponseAlg: KeyManagementAlgRSAOAEP, IntrospectionEncryptedResponseAlg: KeyManagementAlgRSAOAEP,
		}, expected: []string{"authorization_encrypted_response_alg", "id_token_encrypted_response_alg", "introspection_encrypted_response_alg", "userinfo_encrypted_response_alg"}},
		{name: "ShouldHaveAContentEncryptionWhichIsAbsent", have: ClientMetadata{
			IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP, IDTokenEncryptedResponseEnc: ContentEncryptionAlgA256GCM,
		}, response: `"id_token_encrypted_response_alg":"RSA-OAEP"`, expected: []string{"id_token_encrypted_response_enc"}},
		{name: "ShouldHaveNothingWhichWasNotRequested", response: `"id_token_signed_response_alg":"RS256"`},
		{name: "ShouldHaveAnotherAlgorithm", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgES256}, response: `"id_token_signed_response_alg":"RS256"`, expected: []string{"id_token_signed_response_alg"}},
		{name: "ShouldHaveAShorterList", have: ClientMetadata{GrantTypes: []string{"a", "b"}}, response: `"grant_types":["a"]`, expected: []string{"grant_types"}},
		{name: "ShouldHaveWordsInAnotherOrder", have: ClientMetadata{ClientName: "My App"}, response: `"client_name":"App My"`, expected: []string{"client_name"}},
		{name: "ShouldHaveAnotherPreference", have: ClientMetadata{DefaultACRValues: []string{"a", "b"}}, response: `"default_acr_values":["b","a"]`, expected: []string{"default_acr_values"}},
		{name: "ShouldHaveAnAlgorithmWhichWasRemoved", have: ClientMetadata{UserInfoSignedResponseAlg: SigningAlgES256}, response: `"userinfo_signed_response_alg":""`, expected: []string{"userinfo_signed_response_alg"}},
		{name: "ShouldHaveAProtectionWhichIsOff", have: ClientMetadata{DPoPBoundAccessTokens: true}, response: `"dpop_bound_access_tokens":false`, expected: []string{"dpop_bound_access_tokens"}},
		{name: "ShouldHaveEveryProtectionWhichIsAbsent", have: ClientMetadata{
			DPoPBoundAccessTokens: true, TLSClientCertificateBoundAccessTokens: true, RequireSignedRequestObject: true, RequirePushedAuthorizationRequests: true,
		}, expected: []string{"dpop_bound_access_tokens", "require_pushed_authorization_requests", "require_signed_request_object", "tls_client_certificate_bound_access_tokens"}},
		{name: "ShouldHaveAnotherExtraMember", have: ClientMetadata{Extra: map[string]any{"a": []int{1}}}, response: `"a":[2]`, expected: []string{"a"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRegistrationTest(t)
			test.respond(http.StatusCreated, `{"client_id":"a"`+strings.TrimSuffix(","+tc.response, ",")+`}`)

			registration, err := Register(t.Context(), test.config(), tc.have)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, registration.Replaced)
		})
	}
}

func TestRegisterReplacedKeys(t *testing.T) {
	keys := newTestKeys(t)
	first := jose.JSONWebKey{Key: keys.ecdsa.Public(), KeyID: "a", Algorithm: algES256, Use: keyUseSignature}
	second := jose.JSONWebKey{Key: keys.rsa.Public(), KeyID: "b"}

	testCases := []struct {
		name     string
		response any
		expected []string
	}{
		{name: "ShouldAcceptTheSameKeys", response: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first, second}}},
		{name: "ShouldAcceptAnotherOrderAndForm", response: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: second.Key}, {Key: first.Key, KeyID: "a"}}}},
		{name: "ShouldAcceptWhatTheServerDidNotSend"},
		{name: "ShouldHaveNoKeys", response: map[string]any{"keys": []any{}}, expected: []string{"jwks"}},
		{name: "ShouldHaveFewerKeys", response: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first}}, expected: []string{"jwks"}},
		{name: "ShouldHaveAnotherKey", response: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first, {Key: keys.ed25519.Public()}}}, expected: []string{"jwks"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			response, err := jsonv2.Marshal(map[string]any{"client_id": "a", "jwks": tc.response})
			require.NoError(t, err)

			test := newRegistrationTest(t)
			test.respond(http.StatusCreated, string(response))

			registration, err := Register(t.Context(), test.config(), ClientMetadata{JWKS: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{first, second}}})
			require.NoError(t, err)
			assert.Equal(t, tc.expected, registration.Replaced)
		})
	}
}

func TestRegistrationApply(t *testing.T) {
	keys := newTestKeys(t)

	const secret = "0123456789abcdef0123456789abcdef"

	private, err := PrivateKeyJWT(keys.rsa, SigningAlgPS256, "")
	require.NoError(t, err)

	mac, err := NewIDTokenMAC(secret, SigningAlgHS256)
	require.NoError(t, err)

	requests, err := NewRequestObjects(keys.rsa, SigningAlgPS256, "")
	require.NoError(t, err)

	unsigned, err := NewUnsignedRequestObjects()
	require.NoError(t, err)

	testCases := []struct {
		name     string
		have     ClientMetadata
		replaced []string
		modify   func(*Registration)
		config   Config
		expected func(*testing.T, Config)
		err      string
	}{
		{name: "ShouldUseTheSecretByDefault", expected: func(t *testing.T, c Config) {
			assert.Equal(t, "https://idp.example.com", c.Issuer)
			assert.Equal(t, "id", c.ClientID)
			assert.Equal(t, ClientSecretBasic(secret), c.Auth)
			assert.Empty(t, c.IDTokenSigningAlg)
		}},
		{name: "ShouldUseTheSecretInTheBody", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretPost}, expected: func(t *testing.T, c Config) {
			assert.Equal(t, ClientSecretPost(secret), c.Auth)
		}},
		{name: "ShouldUseTheSecretForAnAssertion", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretJWT}, expected: func(t *testing.T, c Config) {
			assert.Equal(t, []string{methodClientSecretJWT}, c.Auth.Methods())
			assert.Equal(t, SigningAlgHS256, c.Auth.SigningAlg())
		}},
		{name: "ShouldUseNoSecret", have: ClientMetadata{TokenEndpointAuthMethod: methodNone}, modify: func(r *Registration) { r.ClientSecret = "" }, expected: func(t *testing.T, c Config) {
			assert.Equal(t, NoClientSecret(), c.Auth)
		}},
		{name: "ShouldUseACertificate", have: ClientMetadata{TokenEndpointAuthMethod: methodTLSClientAuth}, expected: func(t *testing.T, c Config) {
			assert.Equal(t, TLSClientAuth(), c.Auth)
		}},
		{name: "ShouldUseASelfSignedCertificate", have: ClientMetadata{TokenEndpointAuthMethod: methodSelfSignedTLSClientAuth}, expected: func(t *testing.T, c Config) {
			assert.Equal(t, SelfSignedTLSClientAuth(), c.Auth)
		}},
		{name: "ShouldKeepTheKeyOfTheCaller", have: ClientMetadata{TokenEndpointAuthMethod: methodPrivateKeyJWT, TokenEndpointAuthSigningAlg: SigningAlgPS256}, config: Config{Auth: private}, expected: func(t *testing.T, c Config) {
			assert.Same(t, private, c.Auth)
		}},
		{name: "ShouldSetTheResponses", have: ClientMetadata{
			IDTokenSignedResponseAlg: SigningAlgES256, AuthorizationSignedResponseAlg: SigningAlgPS256, UserInfoSignedResponseAlg: SigningAlgEdDSA,
			IntrospectionSignedResponseAlg: SigningAlgRS256, IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP256,
		}, expected: func(t *testing.T, c Config) {
			assert.Equal(t, SigningAlgES256, c.IDTokenSigningAlg)
			assert.Equal(t, SigningAlgPS256, c.AuthorizationSigningAlg)
			assert.Equal(t, SigningAlgEdDSA, c.UserInfoSigningAlg)
			assert.Equal(t, SigningAlgRS256, c.IntrospectionSigningAlg)
			assert.Equal(t, Encryption{Alg: KeyManagementAlgRSAOAEP256, Enc: ContentEncryptionAlgA128CBCHS256}, c.IDTokenEncryption)
		}},
		{name: "ShouldTakeNoneAsPlainJSON", have: ClientMetadata{UserInfoSignedResponseAlg: algNone, IntrospectionSignedResponseAlg: algNone}, expected: func(t *testing.T, c Config) {
			assert.Empty(t, c.UserInfoSigningAlg)
			assert.Empty(t, c.IntrospectionSigningAlg)
		}},
		{name: "ShouldSetTheProtections", have: ClientMetadata{TLSClientCertificateBoundAccessTokens: true, RequirePushedAuthorizationRequests: true}, expected: func(t *testing.T, c Config) {
			assert.True(t, c.MutualTLS)
			assert.True(t, c.RequirePAR)
		}},
		{name: "ShouldAcceptWhatIsConfiguredTheSame", have: ClientMetadata{
			IDTokenSignedResponseAlg: SigningAlgES256, IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP, IDTokenEncryptedResponseEnc: ContentEncryptionAlgA128CBCHS256, RequestObjectSigningAlg: SigningAlgPS256, RequireSignedRequestObject: true,
		}, config: Config{IDTokenSigningAlg: SigningAlgES256, IDTokenEncryption: Encryption{Alg: KeyManagementAlgRSAOAEP}, RequestObjects: requests}},
		{name: "ShouldAcceptAMAC", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgHS256}, config: Config{IDTokenMAC: mac}, expected: func(t *testing.T, c Config) {
			assert.Empty(t, c.IDTokenSigningAlg)
		}},
		{name: "ShouldAcceptAHarmlessReplacement", replaced: []string{"client_name", "grant_types"}},
		{name: "ShouldAcceptAReplacementWhichIsConfigured", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgRS256}, replaced: []string{"id_token_signed_response_alg"}, config: Config{IDTokenSigningAlg: SigningAlgRS256}},

		{name: "ShouldRefuseAnotherIssuer", config: Config{Issuer: "https://other.example.com"}, err: "another issuer"},
		{name: "ShouldRefuseAnotherClientID", config: Config{ClientID: "other"}, err: "another client id"},
		{name: "ShouldRefuseAnEmptyRegistration", modify: func(r *Registration) { *r = Registration{} }, err: "no issuer or client id"},
		{name: "ShouldRefuseAnExpiredSecret", modify: func(r *Registration) { r.ClientSecretExpiresAt = testNow }, err: "expired"},
		{name: "ShouldRefuseAMissingSecret", modify: func(r *Registration) { r.ClientSecret = "" }, err: "has no secret"},
		{name: "ShouldRefuseAShortSecretForAnAssertion", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretJWT}, modify: func(r *Registration) { r.ClientSecret = "short" }, err: "invalid"},
		{name: "ShouldRefuseAMissingKey", have: ClientMetadata{TokenEndpointAuthMethod: methodPrivateKeyJWT}, err: "Config.Auth must have"},
		{name: "ShouldRefuseAnotherMethod", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretBasic}, config: Config{Auth: private}, err: "token_endpoint_auth_method"},
		{name: "ShouldRefuseAnotherAssertionAlgorithm", have: ClientMetadata{TokenEndpointAuthSigningAlg: SigningAlgRS256}, config: Config{Auth: private}, err: "token_endpoint_auth_signing_alg"},
		{name: "ShouldRefuseAnAlgorithmWhichWasRemoved", replaced: []string{"userinfo_signed_response_alg"}, err: "userinfo_signed_response_alg"},
		{name: "ShouldRefuseAConfiguredAlgorithmWhichWasRemoved", replaced: []string{"userinfo_signed_response_alg"}, config: Config{UserInfoSigningAlg: SigningAlgRS256}, err: "userinfo_signed_response_alg"},
		{name: "ShouldRefuseAnEncryptionWhichWasRemoved", replaced: []string{"id_token_encrypted_response_alg"}, err: "id_token_encrypted_response_alg"},
		{name: "ShouldRefuseAKeyAlgorithmBesideTheMAC", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgRS256}, config: Config{IDTokenMAC: mac}, err: "Config.IDTokenMAC"},
		{name: "ShouldKeepTheMethodOfTheCallerWhenItIsAbsent", replaced: []string{"token_endpoint_auth_method"}, config: Config{Auth: private}, expected: func(t *testing.T, c Config) {
			assert.Same(t, private, c.Auth)
		}},
		{name: "ShouldRefuseAMethodWhichIsAbsent", replaced: []string{"token_endpoint_auth_method"}, err: "token_endpoint_auth_method"},
		{name: "ShouldRefuseAReplacedMethod", have: ClientMetadata{TokenEndpointAuthMethod: methodClientSecretBasic}, replaced: []string{"token_endpoint_auth_method"}, err: "Registration.Replaced"},
		{name: "ShouldRefuseAnotherIDTokenAlgorithm", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgRS256}, config: Config{IDTokenSigningAlg: SigningAlgPS256}, err: "Config.IDTokenSigningAlg"},
		{name: "ShouldRefuseAReplacedAlgorithm", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgRS256}, replaced: []string{"id_token_signed_response_alg"}, err: "Registration.Replaced"},
		{name: "ShouldRefuseAnAlgorithmWhichIsNotPermitted", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgRS256}, config: Config{PermittedSigningAlgs: []SigningAlg{SigningAlgPS256}}, err: "not permitted"},
		{name: "ShouldRefuseUnsignedIDTokens", have: ClientMetadata{IDTokenSignedResponseAlg: algNone}, err: "not permitted"},
		{name: "ShouldRefuseUnsignedUserInfoWhichIsConfigured", have: ClientMetadata{UserInfoSignedResponseAlg: algNone}, config: Config{UserInfoSigningAlg: SigningAlgRS256}, err: "Config.UserInfoSigningAlg"},
		{name: "ShouldRefuseAMACWithoutTheSecret", have: ClientMetadata{IDTokenSignedResponseAlg: SigningAlgHS256}, err: "Config.IDTokenMAC"},
		{name: "ShouldRefuseAnotherEncryption", have: ClientMetadata{IDTokenEncryptedResponseAlg: KeyManagementAlgRSAOAEP}, config: Config{IDTokenEncryption: Encryption{Alg: KeyManagementAlgRSAOAEP256}}, err: "Config.IDTokenEncryption"},
		{name: "ShouldRefuseAReplacedEncryption", have: ClientMetadata{UserInfoEncryptedResponseAlg: KeyManagementAlgRSAOAEP}, replaced: []string{"userinfo_encrypted_response_enc"}, err: "userinfo_encrypted_response_enc"},
		{name: "ShouldRefuseDPoPWithoutAKey", have: ClientMetadata{DPoPBoundAccessTokens: true}, err: "Config.DPoP"},
		{name: "ShouldRefuseSignedRequestsWithoutAKey", have: ClientMetadata{RequireSignedRequestObject: true}, err: "Config.RequestObjects"},
		{name: "ShouldRefuseUnsignedRequestsWhichMustBeSigned", have: ClientMetadata{RequireSignedRequestObject: true}, config: Config{RequestObjects: unsigned}, err: "Config.RequestObjects"},
		{name: "ShouldRefuseUnsignedRequestsForAnAlgorithm", have: ClientMetadata{RequestObjectSigningAlg: SigningAlgPS256}, config: Config{RequestObjects: unsigned}, err: "Config.RequestObjects"},
		{name: "ShouldRefuseAnotherRequestAlgorithm", have: ClientMetadata{RequestObjectSigningAlg: SigningAlgRS256}, config: Config{RequestObjects: requests}, err: "Config.RequestObjects"},
		{name: "ShouldRefuseAProtectionWhichWasNotRegistered", replaced: []string{"dpop_bound_access_tokens"}, err: "dpop_bound_access_tokens"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			registration := &Registration{Issuer: "https://idp.example.com", ClientID: "id", ClientSecret: secret, Metadata: tc.have, Replaced: tc.replaced}
			if tc.modify != nil {
				tc.modify(registration)
			}

			tc.config.Clock = func() time.Time { return testNow }

			config, err := registration.Apply(tc.config)

			if tc.err != "" {
				require.ErrorIs(t, err, ErrConfigInvalid)
				assert.ErrorContains(t, err, tc.err)
				assert.NotContains(t, err.Error(), secret)

				return
			}

			require.NoError(t, err)

			if tc.expected != nil {
				tc.expected(t, config)
			}
		})
	}
}

func TestRegistrationShouldBeRedacted(t *testing.T) {
	registration := Registration{Issuer: "https://idp.example.com", ClientID: "id", ClientSecret: "hidden", RegistrationAccessToken: "hidden", Metadata: ClientMetadata{SoftwareStatement: "hidden"}}

	log := &strings.Builder{}
	slog.New(slog.NewJSONHandler(log, nil)).Info("a", "registration", registration)

	for _, output := range []string{
		fmt.Sprintf("%v", registration), fmt.Sprintf("%+v", &registration), fmt.Sprintf("%#v", registration), fmt.Sprintf("%x", registration), registration.GoString(), log.String(),
	} {
		assert.Contains(t, output, "Registration{issuer: https://idp.example.com, client_id: id}")
		assert.NotContains(t, output, "hidden")
	}
}

type registrationTest struct {
	provider *testProvider
	requests []registrationRequest
}

type registrationRequest struct {
	method string
	header http.Header
	body   string
}

func newRegistrationTest(t *testing.T) *registrationTest {
	t.Helper()

	test := &registrationTest{provider: newTestProvider(t)}

	for _, path := range []string{wellKnownOpenID, wellKnownOAuth2} {
		metadata := test.provider.metadata()
		metadata[metadataRegistrationEndpoint] = test.provider.URL + testRegistrationPath
		test.provider.handle(path, serveJSON(http.StatusOK, metadata))
	}

	return test
}

func (r *registrationTest) config() RegistrationConfig {
	return RegistrationConfig{Issuer: r.provider.URL, HTTPClient: r.provider.Client()}
}

func (r *registrationTest) respond(status int, body string) {
	r.provider.handle(testRegistrationPath, func(w http.ResponseWriter, request *http.Request) {
		data, _ := io.ReadAll(request.Body)
		r.requests = append(r.requests, registrationRequest{method: request.Method, header: request.Header, body: string(data)})

		w.Header().Set(headerContentType, contentTypeJSON)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}
