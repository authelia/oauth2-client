// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	paramAudience     = "audience"
	paramDeviceSecret = "device_secret"
	paramDisplay      = "display"
	paramLogoutHint   = "logout_hint"
)

const (
	errorInvalidRequest         = "invalid_request"
	errorInvalidRequestObject   = "invalid_request_object"
	errorInvalidTarget          = "invalid_target"
	errorInvalidToken           = "invalid_token"
	errorTemporarilyUnavailable = "temporarily_unavailable"
	errorUnauthorizedClient     = "unauthorized_client"
	errorUnsupportedTokenType   = "unsupported_token_type"
)

const scopeOfflineAccess = "offline_access"

const (
	algES256   = "ES256"
	algES384   = "ES384"
	algES512   = "ES512"
	algEd25519 = "Ed25519"
	algEdDSA   = "EdDSA"
	algMLDSA44 = "ML-DSA-44"
	algMLDSA65 = "ML-DSA-65"
	algMLDSA87 = "ML-DSA-87"
	algPS256   = "PS256"
	algPS384   = "PS384"
	algPS512   = "PS512"
	algRS256   = "RS256"
	algRS384   = "RS384"
	algRS512   = "RS512"
	algHS256   = "HS256"
	algHS384   = "HS384"
	algHS512   = "HS512"

	algRSAOAEP      = "RSA-OAEP"
	algRSAOAEP256   = "RSA-OAEP-256"
	algRSAOAEP384   = "RSA-OAEP-384"
	algRSAOAEP512   = "RSA-OAEP-512"
	algRSA15        = "RSA1_5"
	algECDHES       = "ECDH-ES"
	algECDHESA128KW = "ECDH-ES+A128KW"
	algECDHESA192KW = "ECDH-ES+A192KW"
	algECDHESA256KW = "ECDH-ES+A256KW"
	algA128KW       = "A128KW"
	algA192KW       = "A192KW"
	algA256KW       = "A256KW"
	algA128GCMKW    = "A128GCMKW"
	algA192GCMKW    = "A192GCMKW"
	algA256GCMKW    = "A256GCMKW"
	algDirect       = "dir"

	encA128CBCHS256 = "A128CBC-HS256"
	encA192CBCHS384 = "A192CBC-HS384"
	encA256CBCHS512 = "A256CBC-HS512"
	encA128GCM      = "A128GCM"
	encA192GCM      = "A192GCM"
	encA256GCM      = "A256GCM"
)

const (
	metadataIssuer                                     = "issuer"
	metadataPromptValuesSupported                      = "prompt_values_supported"
	metadataAuthorizationDetailsTypesSupported         = "authorization_details_types_supported"
	metadataClaimsParameterSupported                   = "claims_parameter_supported"
	metadataAuthorizationEncryptionAlgValuesSupported  = "authorization_encryption_alg_values_supported"
	metadataAuthorizationEncryptionEncValuesSupported  = "authorization_encryption_enc_values_supported"
	metadataAuthorizationSigningAlgValuesSupported     = "authorization_signing_alg_values_supported"
	metadataCodeChallengeMethodsSupported              = "code_challenge_methods_supported"
	metadataDPoPSigningAlgValuesSupported              = "dpop_signing_alg_values_supported"
	metadataRefreshTokenExpirationTypesSupported       = "refresh_token_expiration_types_supported"
	metadataIDTokenEncryptionAlgValuesSupported        = "id_token_encryption_alg_values_supported"
	metadataIDTokenEncryptionEncValuesSupported        = "id_token_encryption_enc_values_supported"
	metadataIDTokenSigningAlgValuesSupported           = "id_token_signing_alg_values_supported"
	metadataIntrospectionEncryptionAlgValuesSupported  = "introspection_encryption_alg_values_supported"
	metadataIntrospectionEncryptionEncValuesSupported  = "introspection_encryption_enc_values_supported"
	metadataIntrospectionSigningAlgValuesSupported     = "introspection_signing_alg_values_supported"
	metadataRequestObjectEncryptionAlgValuesSupported  = "request_object_encryption_alg_values_supported"
	metadataRequestObjectEncryptionEncValuesSupported  = "request_object_encryption_enc_values_supported"
	metadataRequestObjectSigningAlgValuesSupported     = "request_object_signing_alg_values_supported"
	metadataResponseTypesSupported                     = "response_types_supported"
	metadataResponseModesSupported                     = "response_modes_supported"
	metadataScopesSupported                            = "scopes_supported"
	metadataSubjectTypesSupported                      = "subject_types_supported"
	metadataRevocationEndpointAuthMethods              = "revocation_endpoint_auth_methods_supported"
	metadataRevocationEndpointAuthSigningAlgs          = "revocation_endpoint_auth_signing_alg_values_supported"
	metadataIntrospectionEndpointAuthMethods           = "introspection_endpoint_auth_methods_supported"
	metadataIntrospectionEndpointAuthSigningAlgs       = "introspection_endpoint_auth_signing_alg_values_supported"
	metadataTokenEndpointAuthMethodsSupported          = "token_endpoint_auth_methods_supported"
	metadataTokenEndpointAuthSigningAlgValuesSupported = "token_endpoint_auth_signing_alg_values_supported"
	metadataUserInfoEncryptionAlgValuesSupported       = "userinfo_encryption_alg_values_supported"
	metadataUserInfoEncryptionEncValuesSupported       = "userinfo_encryption_enc_values_supported"
	metadataUserInfoSigningAlgValuesSupported          = "userinfo_signing_alg_values_supported"
)

const (
	testClientID       = "client"
	testIssuer         = "https://as.example.com"
	testTokenEndpoint  = "https://as.example.com/token"
	testSecretSHA256   = "213fcf489245683273b34c0d6558de9591da6459ef16bb69e4cc4bd1a90316b4"
	testSecretSHA384   = "4740c38012989a562a1afaca3f67a2c0da5553082f06379b2d36d9c02b54ca00b3c5ca8a8eaf7fefc8335a8f17995a16"
	testSecretSHA512   = "b7ecd5a6a329ddd2a755ce43fced935bcb251ead1b13b39433ad253aba42202f5bbae9770fe939838e86bb09429e503a0471e04379a914847f1e83b7ece339b3"
	testAuthSecret     = "an-example-client-secret-which-is-long-enough-for-every-hmac-algorithm"
	testRedirectURI    = "https://client.example.com/cb"
	testCode           = "code-SplxlOBeZQQYbYS6WxSbIA"
	testRefresh        = "refresh-8xLOxBtZp8"
	testResourceA      = "https://a.example.com/api"
	testResourceB      = "https://b.example.com/api"
	testDeviceCode     = "secret-device-code"
	testUserCode       = "WDJB-MJHT"
	testVerification   = "https://issuer.example/verify"
	askedForNew        = "<new>"
	testNonceValue     = "eyJ7S_zG.eyJH0-Z.HX4w-7v"
	testUseNonce       = `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"`
	testUsername       = "peter-the-user"
	testPassword       = "correct-horse-battery"
	testAssertion      = "an.assertion.value"
	testBasicHeader    = "Basic Y2xpZW50OnMzY3IzdC12YWx1ZQ=="
	testSecret         = "s3cr3t-value"
	testIDTokenIssuer  = "https://idp.example.com"
	testNonce          = "n-0S6_WzA2Mj"
	testAccessToken    = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
	testAccessHash     = "77QmUPtjPfzWtF2AnpK9RQ"
	testEncAlg         = algECDHESA256KW
	testEncEnc         = encA256GCM
	testIDTokenHint    = "secret-hint.a+b/c=d&e#f"
	testPostLogoutURI  = "https://app.example.com/logged-out?lang=en&next=%2Fa+b"
	testEndSessionPath = "/logout"
	mtlsPrefix         = "/mtls"
	testNewAccessToken = "access-2YotnFZFEjr1zCsicMWpAA"
	testNewRefresh     = "refresh-tGzv3JOkF0XG5Qx2TlKWIA"
	testToken          = "secret-token-value"
)

var respondPushed = serveJSON(http.StatusCreated, map[string]any{paramRequestURI: "urn:example:a b&c", paramExpiresIn: 60})

var jsonNull = json.RawMessage("null")

var errDeviceKeys = &url.Error{Op: "Get", URL: "https://issuer.example/jwks", Err: io.EOF}

var (
	replyPending  = replyError(errorAuthorizationPending)
	replySlowDown = replyError(errorSlowDown)
	replyTokens   = replyJSON(http.StatusOK, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer})
)

var (
	respondToken         = serveJSON(http.StatusOK, map[string]any{paramAccessToken: "at", paramTokenType: tokenTypeBearer})
	respondUnauthorized  = serveJSON(http.StatusUnauthorized, map[string]any{})
	respondInvalidClient = serveJSON(http.StatusBadRequest, map[string]any{paramError: errorInvalidClient})
	respondInvalidGrant  = serveJSON(http.StatusBadRequest, map[string]any{paramError: errorInvalidGrant})
)

var grantedMembers = map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer}

var errGrant = errors.New("the grant failed")

var refusedGrantParameters = []string{
	paramGrantType, paramClientID, paramClientSecret, paramClientAssertion, paramClientAssertionType, paramScope,
	paramUsername, paramPassword, paramAssertion, paramDeviceCode, paramRefreshToken, paramCode, paramRedirectURI, paramCodeVerifier,
	paramCodeChallenge, paramCodeChallengeMethod, paramNonce, paramRequest, paramRequestURI, paramDPoPJKT, paramToken, paramTokenTypeHint,
}

const storedStateMessage = "de0017a156d101fea149b668747470733a2f2f6f702e6578616d706c652e636f6da143a6636c69656e74a155d93668747470733a2f2f61" +
	"7574682e6578616d706c652e636f6d2f6170692f6964656e746974792f6578616d706c652f63616c6c6261636ba153c420000000000000" +
	"0000000000000000000000000000000000000000000000000000a14ec42041041041041041041041041041041041041041041041041041" +
	"04104104104104a144c3a154ad636f64652069645f746f6b656ea150c42082082082082082082082082082082082082082082082082082" +
	"08208208208208a14f93a66f70656e6964a770726f66696c65a5656d61696ca15291b868747470733a2f2f6170692e6578616d706c652e" +
	"636f6d2fa14da57175657279a151c3a14191a36d6661a14700a148c3a14cc3a142a77375626a656374a14591a9617574685f74696d65a1" +
	"4691a5656d61696ca158d31886caf21c963200a159d31886cb7dcf5fa200a15ac420c30c30c30c30c30c30c30c30c30c30c30c30c30c30" +
	"c30c30c30c30c30c30c30c"

var testNow = time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

const testFrontToken = "front-access-token"

const testGuideAccessToken = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"

var generateTestKeys = sync.OnceValues(func() (keys testKeys, err error) {
	if keys.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return keys, err
	}

	if keys.ecdsa, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return keys, err
	}

	_, keys.ed25519, err = ed25519.GenerateKey(rand.Reader)

	return keys, err
})

var signedModes = []ResponseMode{ResponseModeJWT, ResponseModeQueryJWT, ResponseModeFormPostJWT}

var (
	testEncryptionAlgs = []string{algRSAOAEP, algRSAOAEP256, algRSAOAEP384, algRSAOAEP512, algECDHES, algECDHESA128KW, algECDHESA192KW, algECDHESA256KW}
	testEncryptionEncs = []string{encA128CBCHS256, encA192CBCHS384, encA256CBCHS512, encA128GCM, encA192GCM, encA256GCM}
)

var generateDecryptionKeys = sync.OnceValues(func() (keys decryptionTestKeys, err error) {
	if keys.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return keys, err
	}

	if keys.otherRSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return keys, err
	}

	if keys.ecdsa, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		return keys, err
	}

	keys.otherECDSA, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	return keys, err
})

var errDecryptionSource = errors.New("the key store is down")

var mtlsEndpoints = []mtlsEndpoint{
	{
		name: "Token", member: metadataTokenEndpoint, path: "/token", atResolution: true,
		call: func(ctx context.Context, _ *mtlsTest, client *Client) error {
			_, err := client.ClientCredentials(ctx, WithScopes("a"))

			return err
		},
	},
	{
		name: "PushedAuthorizationRequest", member: metadataPAREndpoint, path: "/par", atResolution: true,
		call: func(ctx context.Context, _ *mtlsTest, client *Client) error {
			_, err := client.Authorize(ctx, testRedirectURI, WithPAR())

			return err
		},
	},
	{
		name: "UserInfo", member: metadataUserInfoEndpoint, path: "/userinfo", atResolution: true,
		call: func(ctx context.Context, test *mtlsTest, client *Client) error {
			_, err := client.UserInfo(ctx, &Result{
				Version:  1,
				Issuer:   test.server.URL,
				ClientID: testClientID,
				Token:    Token{AccessToken: testAccessToken, TokenType: tokenTypeBearer},
				IDToken:  &IDToken{Claims: Claims{ClaimSubject: "john"}},
			})

			return err
		},
	},
	{
		name: "DeviceAuthorization", member: metadataDeviceAuthorizationEndpoint, path: "/device",
		call: func(ctx context.Context, _ *mtlsTest, client *Client) error {
			_, err := client.DeviceAuthorize(ctx)

			return err
		},
	},
	{
		name: "Revocation", member: metadataRevocationEndpoint, path: "/revoke",
		call: func(ctx context.Context, _ *mtlsTest, client *Client) error {
			return client.Revoke(ctx, testToken, "")
		},
	},
	{
		name: "Introspection", member: metadataIntrospectionEndpoint, path: "/introspect",
		call: func(ctx context.Context, _ *mtlsTest, client *Client) error {
			_, err := client.Introspect(ctx, testToken, "")

			return err
		},
	},
}

var testJTI = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'j'}, 32))

var errDevice = errors.New("the device is locked")

var errSave = errors.New("the store is unavailable")

const testDetailType = "payment"

const testRegistrationPath = "/register"

const testRequestURI = "https://app.example.com/requests/a?b=c"
