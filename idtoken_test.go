// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestValidateIDToken(t *testing.T) {
	keys := newTestKeys(t)
	now := testNow.Unix()

	const (
		secret = "secret-value"
		event  = "http://schemas.openid.net/event/backchannel-logout"
	)

	type set = map[string]any

	testCases := []struct {
		name    string
		claims  set
		typ     any
		payload string
		token   string
		opts    func(opts *IDTokenOptions)
		err     error
		message string
	}{
		{name: "ShouldPass"},
		{name: "ShouldPassAudienceArray", claims: set{claimAudience: []string{"client"}}},
		{name: "ShouldPassSingleAudienceWithAForeignAuthorizedParty", claims: set{claimAuthorizedParty: "other"}},
		{name: "ShouldPassMultipleAudiencesWithAuthorizedParty", claims: set{claimAudience: []string{"client", "other"}, "azp": "client"}},
		{name: "ShouldPassSubjectOf255Bytes", claims: set{ClaimSubject: string(bytes.Repeat([]byte("a"), 255))}},
		{name: "ShouldPassTypJWT", typ: "JWT"},
		{name: "ShouldPassUnknownTyp", typ: "id_token+jwt"},
		{name: "ShouldPassTypWhichIsNotAString", typ: 1},
		{name: "ShouldPassOtherEvents", claims: set{claimEvents: set{"https://example.com/event": set{}}}},
		{name: "ShouldPassExpiryJustWithinLeeway", claims: set{claimExpiry: now - 59}},
		{name: "ShouldPassFractionalExpiryWithinLeeway", claims: set{claimExpiry: float64(now) - 59.5}},
		{name: "ShouldPassIssuedAtLeeway", claims: set{claimIssuedAt: now + 60}},
		{name: "ShouldPassNotBeforeAtLeeway", claims: set{claimNotBefore: now + 60}},
		{name: "ShouldPassAccessTokenHash", claims: set{claimAccessTokenHash: testAccessHash}, opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }},
		{name: "ShouldPassAccessTokenWithoutHash", opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }},
		{name: "ShouldPassSkippedNonce", claims: set{claimNonce: secret}, opts: func(o *IDTokenOptions) { o.Nonce, o.SkipNonce = "", true }},
		{name: "ShouldPassRequiredACR", claims: set{ClaimACR: "gold"}, opts: func(o *IDTokenOptions) { o.RequiredACR = []string{"silver", "gold"} }},

		{name: "ShouldRefuseEmptyNonceOption", opts: func(o *IDTokenOptions) { o.Nonce = "" }, err: ErrOptionInvalid, message: "nonce"},
		{name: "ShouldCompareNonceEvenWhenSkipped", claims: set{claimNonce: secret}, opts: func(o *IDTokenOptions) { o.SkipNonce = true }, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "ShouldRefuseSignature", token: signPayload(t, keys.rsa, algPS256, nil, []byte(`{}`)), err: ErrSignatureInvalid},
		{name: "ShouldRefuseNullPayload", payload: `null`, err: ErrClaimInvalid, message: "json object"},
		{name: "ShouldRefuseArrayPayload", payload: `[]`, err: ErrClaimInvalid, message: "json object"},
		{name: "ShouldRefuseDuplicateMember", payload: `{"sub":"secret-value","sub":"secret-value"}`, err: ErrClaimInvalid, message: "json object"},
		{name: "ShouldRefuseTrailingData", payload: `{} {}`, err: ErrClaimInvalid, message: "json object"},

		{name: "ShouldRefuseAccessTokenTyp", typ: jwtTypeAccessToken, err: ErrClaimInvalid, message: "'typ'"},
		{name: "ShouldRefuseLogoutTyp", typ: jwtTypeLogout, err: ErrClaimInvalid, message: "'typ'"},
		{name: "ShouldRefuseSecurityEventTyp", typ: jwtTypeSecurityEvent, err: ErrClaimInvalid, message: "'typ'"},
		{name: "ShouldRefuseIntrospectionTyp", typ: jwtTypeIntrospection, err: ErrClaimInvalid, message: "'typ'"},
		{name: "ShouldRefuseMediaTypeTyp", typ: "application/AT+JWT", err: ErrClaimInvalid, message: "'typ'"},
		{name: "ShouldRefuseBackChannelLogoutEvent", claims: set{claimEvents: set{event: set{}}}, err: ErrClaimInvalid, message: "'events'"},
		{name: "ShouldRefuseBackChannelLogoutEventWithANullValue", claims: set{claimEvents: set{event: nil}}, err: ErrClaimInvalid, message: "'events'"},

		{name: "ShouldRefuseAbsentIssuer", claims: set{claimIssuer: nil}, err: ErrClaimInvalid, message: "'iss'"},
		{name: "ShouldRefuseAnotherIssuer", claims: set{claimIssuer: "https://other.example.com\n"}, err: ErrClaimInvalid, message: `'iss' claim "https://other.example.com" is not "https://idp.example.com"`},
		{name: "ShouldRefuseIssuerWithTrailingSlash", claims: set{claimIssuer: testIDTokenIssuer + "/"}, err: ErrClaimInvalid, message: "'iss'"},
		{name: "ShouldRefuseAbsentSubject", claims: set{ClaimSubject: nil}, err: ErrClaimInvalid, message: "'sub'"},
		{name: "ShouldRefuseEmptySubject", claims: set{ClaimSubject: ""}, err: ErrClaimInvalid, message: "'sub'"},
		{name: "ShouldRefuseNumericSubject", claims: set{ClaimSubject: 1}, err: ErrClaimInvalid, message: "'sub'"},
		{name: "ShouldRefuseSubjectOf256Bytes", claims: set{ClaimSubject: string(bytes.Repeat([]byte("é"), 128))}, err: ErrClaimInvalid, message: "'sub'"},
		{name: "ShouldRefuseAbsentAudience", claims: set{claimAudience: nil}, err: ErrClaimInvalid, message: "'aud'"},
		{name: "ShouldRefuseAudienceWhichIsNotStrings", claims: set{claimAudience: []any{"client", 1}}, err: ErrClaimInvalid, message: "'aud'"},
		{name: "ShouldRefuseAnotherAudience", claims: set{claimAudience: secret}, err: ErrClaimInvalid, message: `'aud' claim does not contain the client id "client"`},
		{name: "ShouldRefuseEmptyAudience", claims: set{claimAudience: []string{}}, err: ErrClaimInvalid, message: "'aud'"},
		{name: "ShouldRefuseAnAudienceWhichIsNotTrusted", claims: set{claimAudience: []string{"client", "other", "project\n1"}, claimAuthorizedParty: "client"}, err: ErrClaimInvalid, message: `'aud' claim has the audience "project1", which is not trusted`},
		{name: "ShouldNeedTheClientAmongTheTrustedAudiences", claims: set{claimAudience: []string{"other"}, claimAuthorizedParty: "client"}, err: ErrClaimInvalid, message: "'aud'"},
		{name: "ShouldRefuseMultipleAudiencesWithoutAuthorizedParty", claims: set{claimAudience: []string{"client", "other"}}, err: ErrClaimInvalid, message: "'azp'"},
		{name: "ShouldRefuseMultipleAudiencesWithAnotherAuthorizedParty", claims: set{claimAudience: []string{"client", "other"}, "azp": secret}, err: ErrClaimInvalid, message: "'azp'"},
		{name: "ShouldRefuseMultipleAudiencesWithANumericAuthorizedParty", claims: set{claimAudience: []string{"client", "other"}, "azp": 1}, err: ErrClaimInvalid, message: "'azp'"},
		{name: "ShouldRefuseARepeatedAudienceWithoutAuthorizedParty", claims: set{claimAudience: []string{"client", "client"}}, err: ErrClaimInvalid, message: "'azp'"},
		{name: "ShouldRefuseAbsentExpiry", claims: set{claimExpiry: nil}, err: ErrClaimInvalid, message: "'exp' claim is not a numeric date"},
		{name: "ShouldRefuseStringExpiry", claims: set{claimExpiry: secret}, err: ErrClaimInvalid, message: "'exp' claim is not a numeric date"},
		{name: "ShouldRefuseExpiryAtLeeway", claims: set{claimExpiry: now - 60}, err: ErrClaimInvalid, message: "'exp'"},
		{name: "ShouldRefuseExpiryWhichOverflows", claims: set{claimExpiry: 1e19}, err: ErrClaimInvalid, message: "'exp' claim is not a numeric date"},
		{name: "ShouldRefuseAbsentIssuedAt", claims: set{claimIssuedAt: nil}, err: ErrClaimInvalid, message: "'iat'"},
		{name: "ShouldRefuseIssuedAfterLeeway", claims: set{claimIssuedAt: now + 61}, err: ErrClaimInvalid, message: "'iat'"},
		{name: "ShouldRefuseFractionalIssuedAfterLeeway", claims: set{claimIssuedAt: float64(now) + 60.5}, err: ErrClaimInvalid, message: "'iat'"},
		{name: "ShouldRefuseIssuedAtWhichWouldWrap", claims: set{claimIssuedAt: float64(math.MaxInt64 - 2048)}, err: ErrClaimInvalid, message: "'iat'"},
		{name: "ShouldRefuseNotBeforeAfterLeeway", claims: set{claimNotBefore: now + 61}, err: ErrClaimInvalid, message: "'nbf'"},
		{name: "ShouldRefuseStringNotBefore", claims: set{claimNotBefore: secret}, err: ErrClaimInvalid, message: "'nbf'"},
		{name: "ShouldRefuseAbsentNonce", claims: set{claimNonce: nil}, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "ShouldRefuseAnotherNonce", claims: set{claimNonce: secret}, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "ShouldRefuseNumericNonce", claims: set{claimNonce: 1}, err: ErrClaimInvalid, message: "'nonce'"},
		{name: "ShouldRefuseAnotherAccessTokenHash", claims: set{claimAccessTokenHash: secret}, opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }, err: ErrClaimInvalid, message: "'at_hash'"},
		{name: "ShouldRefuseEmptyAccessTokenHash", claims: set{claimAccessTokenHash: ""}, opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }, err: ErrClaimInvalid, message: "'at_hash' claim is not a non-empty string"},
		{name: "ShouldRefuseNumericAccessTokenHash", claims: set{claimAccessTokenHash: 1}, opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }, err: ErrClaimInvalid, message: "'at_hash' claim is not a non-empty string"},
		{name: "ShouldRefuseNullAccessTokenHash", claims: set{claimAccessTokenHash: json.RawMessage("null")}, opts: func(o *IDTokenOptions) { o.AccessToken = testAccessToken }, err: ErrClaimInvalid, message: "'at_hash' claim is not a non-empty string"},
		{name: "ShouldPassStateHash", claims: set{claimStateHash: testTokenHash(t, "state")}, opts: func(o *IDTokenOptions) { o.State = "state" }},
		{name: "ShouldPassStateHashWithoutState", claims: set{claimStateHash: "unknown"}},
		{name: "ShouldPassStateWithoutStateHash", opts: func(o *IDTokenOptions) { o.State = "state" }},
		{name: "ShouldRefuseAnotherStateHash", claims: set{claimStateHash: secret}, opts: func(o *IDTokenOptions) { o.State = "state" }, err: ErrClaimInvalid, message: "'s_hash' claim does not match"},
		{name: "ShouldRefuseEmptyStateHash", claims: set{claimStateHash: ""}, opts: func(o *IDTokenOptions) { o.State = "state" }, err: ErrClaimInvalid, message: "'s_hash' claim is not a non-empty string"},
		{name: "ShouldRefuseNumericStateHash", claims: set{claimStateHash: 1}, opts: func(o *IDTokenOptions) { o.State = "state" }, err: ErrClaimInvalid, message: "'s_hash' claim is not a non-empty string"},
		{name: "ShouldRefuseNullStateHash", claims: set{claimStateHash: json.RawMessage("null")}, opts: func(o *IDTokenOptions) { o.State = "state" }, err: ErrClaimInvalid, message: "'s_hash' claim is not a non-empty string"},
		{name: "ShouldRefuseAccessTokenHashWithoutAccessToken", claims: set{claimAccessTokenHash: testAccessHash}, err: ErrClaimInvalid, message: "'at_hash' claim cannot be checked"},
		{name: "ShouldRefuseAbsentACR", opts: func(o *IDTokenOptions) { o.RequiredACR = []string{"gold", ""} }, err: ErrClaimInvalid, message: "'acr'"},
		{name: "ShouldRefuseAnotherACR", claims: set{ClaimACR: secret}, opts: func(o *IDTokenOptions) { o.RequiredACR = []string{"gold"} }, err: ErrClaimInvalid, message: "'acr'"},

		{name: "ShouldCheckIssuerFirst", claims: set{claimIssuer: nil, "sub": nil}, err: ErrClaimInvalid, message: "'iss'"},
		{name: "ShouldCheckSubjectBeforeAudience", claims: set{ClaimSubject: nil, "aud": nil}, err: ErrClaimInvalid, message: "'sub'"},
		{name: "ShouldCheckAuthorizedPartyBeforeExpiry", claims: set{claimAudience: []string{"client", "other"}, "exp": nil}, err: ErrClaimInvalid, message: "'azp'"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, func(c *Config) { c.TrustedAudiences = []string{"other"} })
			claims := testClaims(tc.claims)

			raw := tc.token

			switch {
			case raw != "":
			case tc.payload != "":
				raw = signPayload(t, keys.rsa, algRS256, tc.typ, []byte(tc.payload))
			case tc.typ != nil:
				signed := signIDToken(t, keys.rsa, algRS256, claims)
				payload, err := base64.RawURLEncoding.DecodeString(strings.Split(signed, ".")[1])
				require.NoError(t, err)

				raw = signPayload(t, keys.rsa, algRS256, tc.typ, payload)
			default:
				raw = signIDToken(t, keys.rsa, algRS256, claims)
			}

			opts := IDTokenOptions{Nonce: testNonce}
			if tc.opts != nil {
				tc.opts(&opts)
			}

			token, err := client.ValidateIDToken(t.Context(), raw, opts)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, token)
				assert.Contains(t, err.Error(), tc.message)

				if !errors.Is(tc.err, ErrOptionInvalid) {
					assert.ErrorContains(t, err, "the id token was refused: ")
				}

				for _, value := range []string{secret, testNonce, testAccessToken, testAccessHash, raw} {
					assert.NotContains(t, err.Error(), value)
				}

				return
			}

			require.NoError(t, err)
			assert.Equal(t, raw, token.Raw)
			assert.Equal(t, testIDTokenIssuer, token.Claims.Issuer())
			assert.NotEmpty(t, token.Claims.Subject())
		})
	}
}

func TestValidateIDTokenShouldCopyTheTrustedAudiences(t *testing.T) {
	keys := newTestKeys(t)
	trusted := []string{"other"}
	client := newIDTokenClient(t, keys, func(c *Config) { c.TrustedAudiences = trusted })

	trusted[0] = "changed"

	raw := signIDToken(t, keys.rsa, algRS256, testClaims(map[string]any{claimAudience: []string{"client", "changed"}, claimAuthorizedParty: "client"}))

	_, err := client.ValidateIDToken(t.Context(), raw, IDTokenOptions{Nonce: testNonce})
	require.ErrorIs(t, err, ErrClaimInvalid)
}

func TestValidateIDTokenShouldUseTheRecordedAlgorithm(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name   string
		modify func(config *Config)
		key    any
		alg    SigningAlg
		err    error
	}{
		{name: "ShouldPassConfiguredEdDSA", modify: func(c *Config) { c.IDTokenSigningAlg = algEdDSA }, key: keys.ed25519, alg: algEdDSA},
		{name: "ShouldPassAdvertisedES256", modify: func(c *Config) { c.Metadata.IDTokenSigningAlgValuesSupported = []string{algES256} }, key: keys.ecdsa, alg: algES256},
		{name: "ShouldPassWithoutTheOpenIDScope", modify: func(c *Config) { c.Scopes = nil }, key: keys.rsa, alg: algRS256},
		{name: "ShouldReturnTheAlgorithmError", modify: func(c *Config) {
			c.Scopes = nil
			c.Metadata.IDTokenSigningAlgValuesSupported = []string{algHS256}
		}, key: keys.rsa, alg: algRS256, err: ErrMetadataUnsupported},
		{name: "ShouldReturnTheKeyError", modify: func(c *Config) { c.Scopes, c.Keys = nil, nil }, key: keys.rsa, alg: algRS256, err: ErrEndpointMissing},
		{name: "ShouldReturnTheResolveError", modify: func(c *Config) { c.Metadata.IDTokenSigningAlgValuesSupported = []string{algHS256} }, key: keys.rsa, alg: algRS256, err: ErrMetadataUnsupported},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, tc.modify)

			token, err := client.ValidateIDToken(t.Context(), signIDToken(t, tc.key, tc.alg, testClaims(nil)), IDTokenOptions{Nonce: testNonce})

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, token)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "john", token.Claims.Subject())
		})
	}
}

func TestValidateIDTokenAuthTime(t *testing.T) {
	keys := newTestKeys(t)
	noon := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	at := func(hour, minute, second int) int64 {
		return time.Date(2026, time.January, 2, hour, minute, second, 0, time.UTC).Unix()
	}

	testCases := []struct {
		name      string
		authTime  any
		notBefore time.Time
		now       time.Time
		required  bool
		allow     bool
		err       string
	}{
		{name: "ShouldPassAtLeeway", authTime: at(11, 59, 0), notBefore: noon, now: noon},
		{name: "ShouldRefuseBeforeLeeway", authTime: at(11, 58, 59), notBefore: noon, now: noon, err: "is too long ago"},
		{name: "ShouldRefuseAbsent", notBefore: noon, now: noon, err: "is not a numeric date"},
		{name: "ShouldRefuseString", authTime: "12:00", notBefore: noon, now: noon, err: "is not a numeric date"},
		{name: "ShouldPassLongAfterTheRequest", authTime: at(11, 59, 0), notBefore: noon, now: noon.Add(9 * time.Minute)},
		{name: "ShouldPassInTheFutureAtLeeway", authTime: at(12, 1, 0), notBefore: noon, now: noon},
		{name: "ShouldRefuseInTheFutureAfterLeeway", authTime: at(12, 1, 1), notBefore: noon, now: noon, err: "is in the future"},
		{name: "ShouldPassAnOldTimeWithoutAnOption", authTime: at(1, 0, 0), now: noon},
		{name: "ShouldPassAbsentWithoutAnOption", now: noon},
		{name: "ShouldPassNullWithoutAnOption", authTime: json.RawMessage("null"), now: noon},
		{name: "ShouldPassTheFutureAtLeewayWithoutAnOption", authTime: at(12, 1, 0), now: noon},
		{name: "ShouldRefuseTheFutureWithoutAnOption", authTime: at(12, 1, 1), now: noon, err: "is in the future"},
		{name: "ShouldRefuseStringWithoutAnOption", authTime: "12:00", now: noon, err: "is not a numeric date"},
		{name: "ShouldRefuseTheFutureWhenOnlyTheClaimIsRequired", authTime: at(13, 0, 0), now: noon, required: true, err: "is in the future"},
		{name: "ShouldAllowTheFuture", authTime: at(13, 0, 0), now: noon, allow: true},
		{name: "ShouldAllowString", authTime: "12:00", now: noon, allow: true},
		{name: "ShouldAllowTheFutureWhenOnlyTheClaimIsRequired", authTime: at(13, 0, 0), now: noon, required: true, allow: true},
		{name: "ShouldNotAllowStringWhenTheClaimIsRequired", authTime: "12:00", now: noon, required: true, allow: true, err: "is not a numeric date"},
		{name: "ShouldNotAllowTheFutureWithAnEarliestTime", authTime: at(13, 0, 0), notBefore: noon, now: noon, allow: true, err: "is in the future"},
		{name: "ShouldNotAllowStringWithAnEarliestTime", authTime: "12:00", notBefore: noon, now: noon, allow: true, err: "is not a numeric date"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, func(c *Config) { c.Clock, c.AllowInvalidAuthTime = func() time.Time { return tc.now }, tc.allow })
			claims := testClaims(map[string]any{claimIssuedAt: tc.now.Unix(), claimExpiry: tc.now.Add(time.Hour).Unix(), ClaimAuthTime: tc.authTime})

			_, err := client.ValidateIDToken(t.Context(), signIDToken(t, keys.rsa, algRS256, claims), IDTokenOptions{Nonce: testNonce, AuthTimeNotBefore: tc.notBefore, RequireAuthTime: tc.required})

			if tc.err != "" {
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.Contains(t, err.Error(), "'auth_time' claim "+tc.err)

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestAccessTokenHash(t *testing.T) {
	sum256 := sha256.Sum256([]byte(testAccessToken))
	sum384 := sha512.Sum384([]byte(testAccessToken))
	sum512 := sha512.Sum512([]byte(testAccessToken))
	shake256 := sha3.SumSHAKE256([]byte(testAccessToken), 64)

	half := func(sum []byte) string {
		return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
	}

	require.Equal(t, testAccessHash, half(sum256[:]))

	expected := map[SigningAlg]string{
		"RS256": testAccessHash, "PS256": testAccessHash, "ES256": testAccessHash,
		"RS384": half(sum384[:]), "PS384": half(sum384[:]), "ES384": half(sum384[:]),
		"RS512": half(sum512[:]), "PS512": half(sum512[:]), "ES512": half(sum512[:]),
		"EdDSA": half(sum512[:]), "Ed25519": half(sum512[:]),
		"ML-DSA-44": half(shake256), "ML-DSA-65": half(shake256), "ML-DSA-87": half(shake256),
	}

	require.ElementsMatch(t, supportedSigningAlgs, slices.Collect(maps.Keys(expected)))

	for alg, hash := range expected {
		t.Run("Should"+string(alg), func(t *testing.T) {
			actual, ok := tokenHash(alg, testAccessToken)
			assert.True(t, ok)
			assert.Equal(t, hash, actual)
		})
	}

	t.Run("ShouldMatchTheExamplesOfTheGuide", func(t *testing.T) {
		for hash, algs := range map[string][]SigningAlg{
			"xsZZrUssMXjL3FBlzoSh2g":                      {algRS256, algPS256, algES256},
			"adt46pcdiB-l6eTNifgoVM-5AIJAxq84":            {algRS384, algPS384, algES384},
			"p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY": {algRS512, algPS512, algES512, algEdDSA, algEd25519},
			"sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I": {algMLDSA44, algMLDSA65, algMLDSA87},
		} {
			for _, alg := range algs {
				actual, ok := tokenHash(alg, testGuideAccessToken)
				assert.True(t, ok, alg)
				assert.Equal(t, hash, actual, alg)
			}
		}
	})

	t.Run("ShouldMatchTheCodeHashOfTheExampleOfOpenIDConnectCore", func(t *testing.T) {
		actual, ok := tokenHash(algRS256, "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk")
		assert.True(t, ok)
		assert.Equal(t, "LDktKdoQak3Pk0cnXxCltA", actual)
	})

	// FAPI 1.0 Part 2: Advanced Appendix A.1 and A.2.
	t.Run("ShouldMatchTheStateHashOfTheExampleOfFAPI", func(t *testing.T) {
		actual, ok := tokenHash(SigningAlgPS256, "VgSUIEnflnDxTe1vAtr54o")
		assert.True(t, ok)
		assert.Equal(t, "9s6CBbOxiKE65d9-Qr0QIQ", actual)
	})

	t.Run("ShouldRefuseAnUnknownAlgorithm", func(t *testing.T) {
		for _, alg := range []SigningAlg{"", algNone, "HS1", "rs256"} {
			actual, ok := tokenHash(alg, testAccessToken)
			assert.False(t, ok, alg)
			assert.Empty(t, actual, alg)

			err := checkAccessTokenHash(Claims{claimAccessTokenHash: half(sum512[:])}, alg, testAccessToken)
			require.ErrorIs(t, err, ErrClaimInvalid, alg)
			assert.Contains(t, err.Error(), "'at_hash' claim cannot be checked with the signing algorithm", alg)
		}
	})
}

func TestValidateIDTokenAgeLimit(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name     string
		limit    time.Duration
		leeway   time.Duration
		have     time.Duration
		expected bool
	}{
		{name: "ShouldAcceptTheDefaultLimit", have: 11 * time.Minute, expected: true},
		{name: "ShouldRefuseMoreThanTheDefaultLimit", have: 11*time.Minute + time.Second},
		{name: "ShouldAcceptTheDefaultLimitWithoutLeeway", leeway: -1, have: 10 * time.Minute, expected: true},
		{name: "ShouldRefuseMoreThanTheDefaultLimitWithoutLeeway", leeway: -1, have: 10*time.Minute + time.Second},
		{name: "ShouldAcceptAShorterLimit", limit: time.Minute, have: 2 * time.Minute, expected: true},
		{name: "ShouldRefuseMoreThanAShorterLimit", limit: time.Minute, have: 2*time.Minute + time.Second},
		{name: "ShouldAcceptALongerLimit", limit: time.Hour, have: 61 * time.Minute, expected: true},
		{name: "ShouldRefuseMoreThanALongerLimit", limit: time.Hour, have: 61*time.Minute + time.Second},
		{name: "ShouldAcceptTheLongestLimit", limit: math.MaxInt64, have: 1000 * time.Hour, expected: true},
		{name: "ShouldAcceptAnyAgeWithoutALimit", limit: -1, have: 1000 * time.Hour, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, func(c *Config) { c.TokenAgeLimit, c.Leeway = tc.limit, tc.leeway })
			raw := signIDToken(t, keys.rsa, algRS256, testClaims(map[string]any{claimIssuedAt: testNow.Add(-tc.have).Unix()}))

			token, err := client.ValidateIDToken(t.Context(), raw, IDTokenOptions{Nonce: testNonce})
			if tc.expected {
				require.NoError(t, err)
				assert.NotNil(t, token)

				return
			}

			require.ErrorIs(t, err, ErrClaimInvalid)
			assert.ErrorContains(t, err, "'iat' claim is too long ago")
			assert.Nil(t, token)
		})
	}
}

func TestIDTokenShouldRedact(t *testing.T) {
	const raw = "header.payload.signature"

	token := IDToken{Raw: raw, Claims: Claims{claimIssuer: testIDTokenIssuer + "\n", ClaimSubject: "john", "email": "john@example.com"}}
	opts := IDTokenOptions{Nonce: testNonce, AccessToken: testAccessToken, State: "secret-state", RequiredACR: []string{"gold"}}

	testCases := []struct {
		name     string
		value    any
		expected string
	}{
		{name: "ShouldRedactIDToken", value: token, expected: "IDToken{iss: https://idp.example.com, sub: john}"},
		{name: "ShouldRedactIDTokenPointer", value: &token, expected: "IDToken{iss: https://idp.example.com, sub: john}"},
		{name: "ShouldRedactOptions", value: opts, expected: "IDTokenOptions{skip_nonce: false, auth_time_not_before: unset, required_acr: [gold], require_auth_time: false}"},
		{name: "ShouldRedactOptionsPointer", value: &opts, expected: "IDTokenOptions{skip_nonce: false, auth_time_not_before: unset, required_acr: [gold], require_auth_time: false}"},
		{name: "ShouldFormatTheAuthTime", value: IDTokenOptions{SkipNonce: true, AuthTimeNotBefore: testNow}, expected: "IDTokenOptions{skip_nonce: true, auth_time_not_before: 2026-01-02T03:04:05Z, required_acr: [], require_auth_time: false}"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
				assert.Equal(t, tc.expected, fmt.Sprintf(verb, tc.value), verb)
			}

			assert.Equal(t, tc.expected, tc.value.(fmt.Stringer).String())
			assert.Equal(t, tc.expected, tc.value.(fmt.GoStringer).GoString())

			for name, output := range logged(tc.value) {
				assert.Contains(t, output, "IDToken", name)
				assert.NotContains(t, output, testNonce, name)
				assert.NotContains(t, output, testAccessToken, name)
				assert.NotContains(t, output, raw, name)
				assert.NotContains(t, output, "john@example.com", name)
			}
		})
	}
}

func TestClaims(t *testing.T) {
	claims := Claims{
		claimIssuer: testIDTokenIssuer, ClaimSubject: "john", claimAudience: []any{"a", "b"}, ClaimACR: "gold", ClaimAMR: []any{"pwd", "otp"},
		"single": "a", "mixed": []any{"a", 1, "b"}, "number": float64(1), "list": []string{"x"}, "time": float64(1700000000.5), "negative": float64(-1),
		"nan": math.NaN(), "inf": math.Inf(1), "ninf": math.Inf(-1), "huge": 1e19, "nhuge": -1e19,
	}

	t.Run("ShouldReturnTheRegisteredClaims", func(t *testing.T) {
		assert.Equal(t, testIDTokenIssuer, claims.Issuer())
		assert.Equal(t, "john", claims.Subject())
		assert.Equal(t, "gold", claims.ACR())
		assert.Equal(t, []string{"pwd", "otp"}, claims.AMR())

		audience, ok := claims.Audience()
		assert.True(t, ok)
		assert.Equal(t, []string{"a", "b"}, audience)
	})

	t.Run("ShouldReturnTheAudienceOfOneStringOrStrings", func(t *testing.T) {
		for _, value := range []any{"a", []string{"a"}, []any{"a"}} {
			audience, ok := Claims{claimAudience: value}.Audience()
			assert.True(t, ok)
			assert.Equal(t, []string{"a"}, audience)
		}
	})

	t.Run("ShouldRefuseAnAudienceWhichIsNotStrings", func(t *testing.T) {
		for _, c := range []Claims{nil, {}, {claimAudience: 1}, {claimAudience: nil}, {claimAudience: []any{"a", 1}}} {
			audience, ok := c.Audience()
			assert.False(t, ok)
			assert.Nil(t, audience)
		}
	})

	t.Run("ShouldReturnStrings", func(t *testing.T) {
		assert.Equal(t, "a", claims.String("single"))
		assert.Empty(t, claims.String("number"))
		assert.Empty(t, claims.String("absent"))
		assert.Equal(t, []string{"a"}, claims.Strings("single"))
		assert.Equal(t, []string{"x"}, claims.Strings("list"))
		assert.Equal(t, []string{"a", "b"}, claims.Strings("mixed"))
		assert.Nil(t, claims.Strings("number"))
		assert.Nil(t, claims.Strings("absent"))
	})

	t.Run("ShouldReturnCopies", func(t *testing.T) {
		c := Claims{claimAudience: []string{"a"}, ClaimAMR: []string{"pwd"}}

		audience, _ := c.Audience()
		audience[0] = "changed"
		c.AMR()[0] = "changed"

		assert.Equal(t, Claims{claimAudience: []string{"a"}, ClaimAMR: []string{"pwd"}}, c)
	})

	t.Run("ShouldReturnTimes", func(t *testing.T) {
		value, ok := claims.Time("time")
		assert.True(t, ok)
		assert.True(t, value.Equal(time.Unix(1700000000, 500000000)))

		value, ok = claims.Time("negative")
		assert.True(t, ok)
		assert.True(t, value.Equal(time.Unix(-1, 0)))

		for _, name := range []string{"absent", ClaimSubject, "nan", "inf", "ninf", "huge", "nhuge"} {
			value, ok = claims.Time(name)
			assert.False(t, ok, name)
			assert.True(t, value.IsZero(), name)
		}
	})

	t.Run("ShouldBeSafeOnNil", func(t *testing.T) {
		var c Claims

		assert.Empty(t, c.Issuer())
		assert.Empty(t, c.Subject())
		assert.Empty(t, c.String("a"))
		assert.Empty(t, c.ACR())
		assert.Nil(t, c.AMR())
		assert.Nil(t, c.Strings("a"))

		_, ok := c.Time("a")
		assert.False(t, ok)
		require.NoError(t, c.Decode(&struct{}{}))
	})

	t.Run("ShouldDecode", func(t *testing.T) {
		var dest struct {
			Subject string   `json:"sub"`
			Issued  int64    `json:"iat"`
			Groups  []string `json:"groups"`
		}

		require.NoError(t, Claims{ClaimSubject: "john", claimIssuedAt: float64(1700000000), "groups": []any{"admin"}}.Decode(&dest))
		assert.Equal(t, "john", dest.Subject)
		assert.Equal(t, int64(1700000000), dest.Issued)
		assert.Equal(t, []string{"admin"}, dest.Groups)
	})

	t.Run("ShouldNotQuoteAValueWhichCannotBeDecoded", func(t *testing.T) {
		var dest struct {
			Subject int8 `json:"sub"`
		}

		for _, c := range []Claims{{ClaimSubject: "secret-value"}, {ClaimSubject: float64(123456)}, {ClaimSubject: math.NaN()}} {
			err := c.Decode(&dest)

			require.ErrorIs(t, err, ErrResponseInvalid)
			assert.NotContains(t, err.Error(), "secret-value")
			assert.NotContains(t, err.Error(), "123456")
		}
	})
}

func FuzzValidateIDToken(f *testing.F) {
	keys, err := generateTestKeys()
	require.NoError(f, err)

	client := newIDTokenClient(f, keys, func(c *Config) {
		c.IDTokenSigningAlg = algES256
		c.Keys = StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.ecdsa.Public()}}})
	})

	claims := []byte(`{"iss":"https://idp.example.com","sub":"john","aud":"client","exp":4102444800,"iat":1767323045,"nonce":"n-0S6_WzA2Mj"}`)

	for _, seed := range []string{
		"", ".", "..", "a.b.c", "eyJhbGciOiJub25lIn0.e30.", `{"payload":"e30","signatures":[]}`,
		signPayload(f, keys.rsa, algRS256, nil, claims),
		signPayload(f, []byte("0123456789012345678901234567890123456789"), algHS256, nil, claims),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		token, err := client.ValidateIDToken(t.Context(), raw, IDTokenOptions{Nonce: testNonce})

		require.Error(t, err)
		require.Nil(t, token)
	})
}

func testPublicKeys(keys testKeys) KeySource {
	return StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: keys.rsa.Public()},
		{Key: keys.ecdsa.Public()},
		{Key: keys.ed25519.Public()},
	}})
}

func newIDTokenClient(t testing.TB, keys testKeys, modify func(config *Config)) *Client {
	t.Helper()

	config := Config{
		Issuer:    testIDTokenIssuer,
		ClientID:  "client",
		Auth:      NoClientSecret(),
		Scopes:    []string{ScopeOpenID},
		Discovery: DiscoveryDisabled,
		Keys:      testPublicKeys(keys),
		Clock:     func() time.Time { return testNow },
	}

	if modify != nil {
		modify(&config)
	}

	client, err := NewClient(config)
	require.NoError(t, err)

	return client
}

func testClaims(changes map[string]any) map[string]any {
	claims := map[string]any{
		claimIssuer:   testIDTokenIssuer,
		ClaimSubject:  "john",
		claimAudience: "client",
		claimExpiry:   testNow.Add(time.Hour).Unix(),
		claimIssuedAt: testNow.Unix(),
		claimNonce:    testNonce,
	}

	for name, value := range changes {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}

	return claims
}

func signPayload(t testing.TB, key any, alg SigningAlg, typ any, payload []byte) string {
	t.Helper()

	options := &jose.SignerOptions{}
	if typ != nil {
		options.WithHeader(jose.HeaderType, typ)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: key}, options)
	require.NoError(t, err)

	signed, err := signer.Sign(payload)
	require.NoError(t, err)

	token, err := signed.CompactSerialize()
	require.NoError(t, err)

	return token
}
