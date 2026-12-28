// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestLogoutTokenFromRequest(t *testing.T) {
	const form = contentTypeForm

	body := func(size int) string {
		return "logout_token=" + strings.Repeat("a", size-len("logout_token="))
	}

	testCases := []struct {
		name        string
		method      string
		target      string
		contentType string
		body        io.Reader
		token       string
		err         error
	}{
		{name: "ShouldReadTheToken", body: strings.NewReader("logout_token=a.b.c"), token: "a.b.c"},
		{name: "ShouldAcceptACharset", contentType: form + "; charset=UTF-8", body: strings.NewReader("logout_token=a.b.c"), token: "a.b.c"},
		{name: "ShouldIgnoreOtherParameters", body: strings.NewReader("state=x&logout_token=a.b.c&other=1&other=2"), token: "a.b.c"},
		{name: "ShouldIgnoreTheQuery", target: "/logout?logout_token=query", body: strings.NewReader("logout_token=a.b.c"), token: "a.b.c"},
		{name: "ShouldReadABodyAtTheLimit", body: strings.NewReader(body(64 << 10)), token: strings.Repeat("a", 64<<10-len("logout_token="))},
		{name: "ShouldRefuseABodyOverTheLimit", body: strings.NewReader(body(64<<10 + 1)), err: ErrResponseTooLarge},
		{name: "ShouldRefuseATokenInTheQuery", target: "/logout?logout_token=secret-token", body: strings.NewReader("")},
		{name: "ShouldRefuseAGet", method: http.MethodGet, target: "/logout?logout_token=secret-token"},
		{name: "ShouldRefuseAGetWithABody", method: http.MethodGet, body: strings.NewReader("logout_token=secret-token")},
		{name: "ShouldRefuseAPut", method: http.MethodPut, body: strings.NewReader("logout_token=secret-token")},
		{name: "ShouldRefuseAnotherContentType", contentType: contentTypeJSON, body: strings.NewReader("logout_token=secret-token")},
		{name: "ShouldRefuseAMultipartForm", contentType: "multipart/form-data; boundary=x", body: strings.NewReader("logout_token=secret-token")},
		{name: "ShouldRefuseNoContentType", contentType: "none", body: strings.NewReader("logout_token=secret-token")},
		{name: "ShouldRefuseNoToken", body: strings.NewReader("other=secret-token")},
		{name: "ShouldRefuseAnEmptyToken", body: strings.NewReader("logout_token=")},
		{name: "ShouldRefuseTwoTokens", body: strings.NewReader("logout_token=secret-token&logout_token=secret-token")},
		{name: "ShouldRefuseAnEmptySecondToken", body: strings.NewReader("logout_token=secret-token&logout_token=")},
		{name: "ShouldRefuseABodyWhichCannotBeParsed", body: strings.NewReader("logout_token=secret-token&a=%zz")},
		{name: "ShouldRefuseABodyWhichCannotBeRead", body: iotest.ErrReader(io.ErrClosedPipe), err: io.ErrClosedPipe},
		{name: "ShouldRefuseABodyWhichEndsEarly", body: io.MultiReader(strings.NewReader("logout_token=secret"), iotest.ErrReader(io.ErrUnexpectedEOF)), err: io.ErrUnexpectedEOF},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			method, target, contentType := tc.method, tc.target, tc.contentType
			if method == "" {
				method = http.MethodPost
			}

			if target == "" {
				target = "/logout"
			}

			request := httptest.NewRequest(method, target, tc.body)

			switch contentType {
			case "":
				request.Header.Set(headerContentType, form)
			case "none":
			default:
				request.Header.Set(headerContentType, contentType)
			}

			token, err := LogoutTokenFromRequest(request)

			if tc.token != "" {
				require.NoError(t, err)
				assert.Equal(t, tc.token, token)

				return
			}

			require.ErrorIs(t, err, ErrLogoutTokenInvalid)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			}

			assert.NotErrorIs(t, err, ErrResponseInvalid)
			assert.NotContains(t, err.Error(), "secret")
			assert.NotContains(t, err.Error(), "authorization response")
			assert.Empty(t, token)
		})
	}

	t.Run("ShouldRefuseAPostWithoutABody", func(t *testing.T) {
		request := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: "/logout"}, Header: http.Header{headerContentType: {form}}}

		token, err := LogoutTokenFromRequest(request)
		require.ErrorIs(t, err, ErrLogoutTokenInvalid)
		assert.Empty(t, token)
	})
}

func TestLogoutTokenFromValues(t *testing.T) {
	testCases := []struct {
		name     string
		have     url.Values
		expected string
		err      error
	}{
		// OpenID Connect Back-Channel Logout 1.0 Section 2.5, whose example is abbreviated.
		{name: "ShouldReadTheExample", have: url.Values{"logout_token": {"eyJhbGci ... .eyJpc3Mi ... .T3BlbklE ..."}}, expected: "eyJhbGci ... .eyJpc3Mi ... .T3BlbklE ..."},
		{name: "ShouldReadTheToken", have: url.Values{"logout_token": {"a.b.c"}}, expected: "a.b.c"},
		{name: "ShouldIgnoreOtherParameters", have: url.Values{"logout_token": {"a.b.c"}, "other": {"1", "2"}}, expected: "a.b.c"},
		{name: "ShouldRefuseNoValues", err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseNoToken", have: url.Values{"other": {"secret-token"}}, err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnEmptyToken", have: url.Values{"logout_token": {""}}, err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseTwoTokens", have: url.Values{"logout_token": {"secret-token", "secret-token"}}, err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnEmptySecondToken", have: url.Values{"logout_token": {"secret-token", ""}}, err: ErrLogoutTokenInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := LogoutTokenFromValues(tc.have)
			assert.Equal(t, tc.expected, actual)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "secret")

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestUnverifiedLogoutTokenTarget(t *testing.T) {
	encode := func(payload string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".secret"
	}

	testCases := []struct {
		name     string
		have     string
		issuer   string
		audience []string
		err      error
	}{
		{name: "ShouldReadAToken", have: signLogoutToken(t, newTestKeys(t), jwtTypeLogout, nil), issuer: testIDTokenIssuer, audience: []string{"client"}},
		{name: "ShouldReadAnAudienceArray", have: encode(`{"iss":"a","aud":["b","c"]}`), issuer: "a", audience: []string{"b", "c"}},
		{name: "ShouldRefuseNoToken", err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnEncryptedToken", have: "secret.a.b.c.d", err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAPayloadWhichIsNotBase64URL", have: "e30.secret=.a", err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAPayloadWhichIsNotJSON", have: encode("secret"), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseANullPayload", have: encode("null"), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseARepeatedIssuer", have: encode(`{"iss":"secret","iss":"a","aud":"b"}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseTrailingData", have: encode(`{"iss":"secret","aud":"b"}{}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseNoIssuer", have: encode(`{"aud":"secret"}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnIssuerOfAWrongType", have: encode(`{"iss":1,"aud":"secret"}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseNoAudience", have: encode(`{"iss":"secret"}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnEmptyAudience", have: encode(`{"iss":"secret","aud":[]}`), err: ErrLogoutTokenInvalid},
		{name: "ShouldRefuseAnAudienceWithANumber", have: encode(`{"iss":"secret","aud":["b",1]}`), err: ErrLogoutTokenInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			issuer, audience, err := UnverifiedLogoutTokenTarget(tc.have)

			assert.Equal(t, tc.issuer, issuer)
			assert.Equal(t, tc.audience, audience)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "secret")

				return
			}

			require.NoError(t, err)
		})
	}
}

func TestBackChannelLogout(t *testing.T) {
	keys := newTestKeys(t)
	now := testNow.Unix()

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	decryption := newDecryptionKeys(t)

	events := func(value any) map[string]any { return map[string]any{claimEvents: value} }
	claim := func(name string, value any) map[string]any { return map[string]any{name: value} }

	payload := func(changes map[string]any, suffix string) string {
		data, marshalErr := json.Marshal(testLogoutClaims(changes))
		require.NoError(t, marshalErr)

		return strings.TrimSuffix(string(data), "}") + suffix
	}

	testCases := []struct {
		name      string
		claims    map[string]any
		typ       any
		payload   string
		token     string
		configure func(*Config)
		err       error
		later     bool
		subject   string
		session   string
	}{
		{name: "ShouldAcceptAToken", typ: jwtTypeLogout},
		{name: "ShouldAcceptATypeInUpperCase", typ: "LOGOUT+JWT"},
		{name: "ShouldAcceptATypeWithTheMediaTypePrefix", typ: "application/logout+jwt"},
		{name: "ShouldRefuseAnAccessTokenType", typ: jwtTypeAccessToken, err: ErrClaimInvalid},
		{name: "ShouldRefuseASecurityEventType", typ: jwtTypeSecurityEvent, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIntrospectionType", typ: jwtTypeIntrospection, err: ErrClaimInvalid},
		{name: "ShouldRefuseAResponseType", typ: "oauth-authz-resp+jwt", err: ErrClaimInvalid},
		{name: "ShouldRefuseAnUnknownType", typ: "application/something", err: ErrClaimInvalid},

		{name: "ShouldAcceptASubjectOnly", claims: claim(claimSessionID, nil), subject: "secret-subject", session: "-"},
		{name: "ShouldAcceptASessionOnly", claims: claim(ClaimSubject, nil), subject: "-", session: "secret-session"},
		{name: "ShouldRefuseNeitherSubjectNorSession", claims: map[string]any{ClaimSubject: nil, claimSessionID: nil}, err: ErrClaimInvalid},
		{name: "ShouldRefuseANullSubject", claims: claim(ClaimSubject, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEmptySubject", claims: claim(ClaimSubject, ""), err: ErrClaimInvalid},
		{name: "ShouldRefuseASubjectOfAWrongType", claims: claim(ClaimSubject, 1), err: ErrClaimInvalid},
		{name: "ShouldAcceptASubjectOf255Bytes", claims: claim(ClaimSubject, strings.Repeat("a", 255)), subject: strings.Repeat("a", 255)},
		{name: "ShouldRefuseASubjectOf256Bytes", claims: claim(ClaimSubject, strings.Repeat("a", 256)), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullSession", claims: claim(claimSessionID, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEmptySession", claims: claim(claimSessionID, ""), err: ErrClaimInvalid},
		{name: "ShouldRefuseASessionOfAWrongType", claims: claim(claimSessionID, []string{"secret-session"}), err: ErrClaimInvalid},

		{name: "ShouldRefuseNoIssuer", claims: claim(paramIssuer, nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullIssuer", claims: claim(paramIssuer, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIssuerOfAWrongType", claims: claim(paramIssuer, 1), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnotherIssuer", claims: claim(paramIssuer, testIDTokenIssuer+"/"), err: ErrClaimInvalid},

		{name: "ShouldAcceptAnAudienceArray", claims: claim(claimAudience, []string{"client"})},
		{name: "ShouldAcceptATrustedAudienceWithoutAnAuthorizedParty", claims: claim(claimAudience, []string{"other", "client"}), configure: func(c *Config) { c.TrustedAudiences = []string{"other"} }},
		{name: "ShouldRefuseAnAudienceWhichIsNotTrusted", claims: claim(claimAudience, []string{"other", "client"}), err: ErrClaimInvalid},
		{name: "ShouldRefuseATrustedAudienceAlone", claims: claim(claimAudience, []string{"other"}), configure: func(c *Config) { c.TrustedAudiences = []string{"other"} }, err: ErrClaimInvalid},
		{name: "ShouldRefuseNoAudience", claims: claim(claimAudience, nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullAudience", claims: claim(claimAudience, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnAudienceOfAWrongType", claims: claim(claimAudience, 1), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnAudienceWithANumber", claims: claim(claimAudience, []any{"client", 1}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEmptyAudience", claims: claim(claimAudience, []string{}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnotherAudience", claims: claim(claimAudience, "other"), err: ErrClaimInvalid},

		{name: "ShouldRefuseNoExpiry", claims: claim(claimExpiry, nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullExpiry", claims: claim(claimExpiry, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnExpiryOfAWrongType", claims: claim(claimExpiry, "4102444800"), err: ErrClaimInvalid},
		{name: "ShouldAcceptAnExpiryWithinTheLeeway", claims: claim(claimExpiry, now-59)},
		{name: "ShouldRefuseAPassedExpiry", claims: claim(claimExpiry, now-60), err: ErrClaimInvalid},
		{name: "ShouldRefuseNoIssuedAt", claims: claim(claimIssuedAt, nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullIssuedAt", claims: claim(claimIssuedAt, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIssuedAtOfAWrongType", claims: claim(claimIssuedAt, "0"), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIssuedAtInTheFuture", claims: claim(claimIssuedAt, now+61), err: ErrClaimInvalid},
		{name: "ShouldAcceptAnIssuedAtOfTheAgeLimit", claims: claim(claimIssuedAt, now-660)},
		{name: "ShouldRefuseAnIssuedAtBeforeTheAgeLimit", claims: claim(claimIssuedAt, now-661), err: ErrClaimInvalid},
		{name: "ShouldAcceptAnOldIssuedAtWithoutAnAgeLimit", claims: claim(claimIssuedAt, now-661), configure: func(c *Config) { c.TokenAgeLimit = -1 }},
		{name: "ShouldAcceptAPassedNotBefore", claims: claim(claimNotBefore, now)},
		{name: "ShouldRefuseANullNotBefore", claims: claim(claimNotBefore, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseANotBeforeOfAWrongType", claims: claim(claimNotBefore, "0"), err: ErrClaimInvalid},
		{name: "ShouldRefuseANotBeforeInTheFuture", claims: claim(claimNotBefore, now+61), err: ErrClaimInvalid},

		{name: "ShouldRefuseNoID", claims: claim(claimID, nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullID", claims: claim(claimID, jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEmptyID", claims: claim(claimID, ""), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIDOfAWrongType", claims: claim(claimID, 1), err: ErrClaimInvalid},

		{name: "ShouldAcceptAnEventWithMembers", claims: events(map[string]any{eventBackChannelLogout: map[string]any{"a": 1}})},
		{name: "ShouldAcceptAnotherEventBeside", claims: events(map[string]any{eventBackChannelLogout: map[string]any{}, "other": 1})},
		{name: "ShouldRefuseNoEvents", claims: events(nil), err: ErrClaimInvalid},
		{name: "ShouldRefuseNullEvents", claims: events(jsonNull), err: ErrClaimInvalid},
		{name: "ShouldRefuseEventsWhichAreAString", claims: events(eventBackChannelLogout), err: ErrClaimInvalid},
		{name: "ShouldRefuseEventsWhichAreAnArray", claims: events([]string{eventBackChannelLogout}), err: ErrClaimInvalid},
		{name: "ShouldRefuseEmptyEvents", claims: events(map[string]any{}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnotherEventOnly", claims: events(map[string]any{"http://schemas.openid.net/event/other": map[string]any{}}), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullEvent", claims: events(map[string]any{eventBackChannelLogout: nil}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEventWhichIsAString", claims: events(map[string]any{eventBackChannelLogout: "{}"}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEventWhichIsAnArray", claims: events(map[string]any{eventBackChannelLogout: []any{}}), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEventWhichIsABoolean", claims: events(map[string]any{eventBackChannelLogout: true}), err: ErrClaimInvalid},

		{name: "ShouldRefuseANonce", claims: claim(claimNonce, testNonce), err: ErrClaimInvalid},
		{name: "ShouldRefuseAnEmptyNonce", claims: claim(claimNonce, ""), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullNonce", claims: claim(claimNonce, jsonNull), err: ErrClaimInvalid},

		{name: "ShouldRefuseAnIDToken", payload: `{"iss":"https://idp.example.com","sub":"secret-subject","aud":"client","exp":4102444800,"iat":1767323045,"nonce":"secret-nonce"}`, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIDTokenWithASession", payload: `{"iss":"https://idp.example.com","sub":"secret-subject","sid":"secret-session","aud":"client","exp":4102444800,"iat":1767323045,"nonce":"secret-nonce"}`, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnIDTokenWithASessionAndNoNonce", typ: "JWT", configure: func(c *Config) { c.AllowUntypedLogoutTokens = true }, payload: `{"iss":"https://idp.example.com","sub":"secret-subject","sid":"secret-session","aud":"client","exp":4102444800,"iat":1767323045,"jti":"secret-id"}`, err: ErrClaimInvalid},
		{name: "ShouldRefuseASignedAuthorizationResponse", payload: `{"iss":"https://idp.example.com","aud":"client","exp":4102444800,"code":"secret-code","state":"secret-state"}`, err: ErrClaimInvalid},

		{name: "ShouldRefuseARepeatedID", payload: payload(nil, `,"jti":"secret-other"}`), err: ErrClaimInvalid},
		{name: "ShouldRefuseARepeatedSubject", payload: payload(nil, `,"sub":"secret-other"}`), err: ErrClaimInvalid},
		{name: "ShouldRefuseARepeatedEvent", payload: payload(map[string]any{claimEvents: nil}, `,"events":{"`+eventBackChannelLogout+`":{},"`+eventBackChannelLogout+`":{}}}`), err: ErrClaimInvalid},
		{name: "ShouldRefuseTrailingData", payload: payload(nil, `}{}`), err: ErrClaimInvalid},
		{name: "ShouldRefuseANullPayload", payload: `null`, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnArrayPayload", payload: `[]`, err: ErrClaimInvalid},

		{name: "ShouldRefuseNoToken", token: "-", err: ErrSignatureInvalid},
		{name: "ShouldRefuseWhatIsNotAToken", token: "secret-token", err: ErrSignatureInvalid},
		{name: "ShouldRefuseAnUnsignedToken", token: unsigned(t, testLogoutClaims(nil)), err: ErrSignatureInvalid},
		{name: "ShouldRefuseAnotherAlgorithm", token: signIDToken(t, keys.ecdsa, algES256, testLogoutClaims(nil)), err: ErrSignatureInvalid},
		{name: "ShouldPostponeAnotherKeyWithoutAKeyID", token: signIDToken(t, other, algRS256, testLogoutClaims(nil)), err: ErrSignatureInvalid, later: true},
		{name: "ShouldRefuseAWrongSignatureForAKnownKeyID", token: signIDToken(t, jose.JSONWebKey{Key: other, KeyID: "known"}, algRS256, testLogoutClaims(nil)), err: ErrSignatureInvalid, configure: func(c *Config) {
			c.Keys = StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.rsa.Public(), KeyID: "known"}}})
		}},
		{name: "ShouldPostponeAnUnknownKeyID", token: signIDToken(t, jose.JSONWebKey{Key: other, KeyID: "unknown"}, algRS256, testLogoutClaims(nil)), err: ErrKeyNotFound, later: true, configure: func(c *Config) {
			c.Keys = StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.rsa.Public(), KeyID: "known"}}})
		}},
		{name: "ShouldPostponeATokenForAKeySourceWithoutASet", err: ErrKeyNotFound, later: true, configure: func(c *Config) {
			c.Keys = StaticKeys(nil)
		}},

		{name: "ShouldAcceptAnEncryptedToken", token: seal(t, decryption, signLogoutToken(t, keys, jwtTypeLogout, nil)), configure: encryptedIDToken(decryption)},
		{name: "ShouldRefuseAPlainTokenWithEncryption", configure: encryptedIDToken(decryption), err: ErrDecryptionFailed},
		{name: "ShouldRefuseAnEncryptedTokenWithoutEncryption", token: seal(t, decryption, signLogoutToken(t, keys, jwtTypeLogout, nil)), err: ErrSignatureInvalid},
		{name: "ShouldRefuseAnotherAlgOfTheEncryption", token: encryptTo(t, algECDHES, testEncEnc, decryption.ecdsa.Public(), "ec", signLogoutToken(t, keys, jwtTypeLogout, nil)), configure: encryptedIDToken(decryption), err: ErrDecryptionFailed},
		{name: "ShouldRefuseAnotherEncOfTheEncryption", token: encryptTo(t, testEncAlg, encA128GCM, decryption.ecdsa.Public(), "ec", signLogoutToken(t, keys, jwtTypeLogout, nil)), configure: encryptedIDToken(decryption), err: ErrDecryptionFailed},
		{name: "ShouldRefuseWhatIsNotATokenWithEncryption", token: "secret-token", configure: encryptedIDToken(decryption), err: ErrDecryptionFailed},
		{name: "ShouldPostponeATokenForAnotherDecryptionKey", token: encryptTo(t, testEncAlg, testEncEnc, decryption.otherECDSA.Public(), "ec", signLogoutToken(t, keys, jwtTypeLogout, nil)), configure: encryptedIDToken(decryption), err: ErrDecryptionFailed, later: true},
		{name: "ShouldPostponeAnUnknownDecryptionKeyID", token: encryptTo(t, testEncAlg, testEncEnc, decryption.ecdsa.Public(), "unknown", signLogoutToken(t, keys, jwtTypeLogout, nil)), configure: encryptedIDToken(decryption), err: ErrDecryptionFailed, later: true},
		{
			name: "ShouldPostponeATokenWithoutADecryptionKeyOfTheAlgorithm", err: ErrDecryptionFailed, later: true,
			token: encryptTo(t, testEncAlg, testEncEnc, decryption.ecdsa.Public(), "", signLogoutToken(t, keys, jwtTypeLogout, nil)),
			configure: func(c *Config) {
				encryptedIDToken(decryption)(c)
				c.DecryptionKeys = StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: decryption.rsa}}})
			},
		},
		{name: "ShouldRefuseWhatIsEncryptedAndNotSigned", token: seal(t, decryption, "secret-content"), configure: encryptedIDToken(decryption), err: ErrSignatureInvalid},
		{
			name: "ShouldPostponeATokenWhichADeviceFailsToDecrypt", err: ErrDecryptionFailed, later: true,
			token: encryptTo(t, algRSAOAEP, testEncEnc, decryption.rsa.Public(), "rsa", signLogoutToken(t, keys, jwtTypeLogout, nil)),
			configure: func(c *Config) {
				c.IDTokenEncryption = Encryption{Alg: algRSAOAEP, Enc: testEncEnc}
				c.DecryptionKeys = StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: opaqueRSA{decryption.otherRSA}, KeyID: "rsa"}}})
			},
		},
		{
			name: "ShouldRefuseAWrongClaimInAnEncryptedToken", err: ErrClaimInvalid,
			token:     seal(t, decryption, signLogoutToken(t, keys, jwtTypeLogout, claim(paramIssuer, "secret-issuer"))),
			configure: encryptedIDToken(decryption),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			replay := &spyReplay{}
			client := newIDTokenClient(t, keys, func(c *Config) {
				c.LogoutReplay = replay

				if tc.configure != nil {
					tc.configure(c)
				}
			})

			token := tc.token

			switch {
			case token == "-":
				token = ""
			case token != "":
			case tc.payload != "":
				token = signPayload(t, keys.rsa, algRS256, cmp.Or(tc.typ, any(jwtTypeLogout)), []byte(tc.payload))
			default:
				token = signLogoutToken(t, keys, cmp.Or(tc.typ, any(jwtTypeLogout)), tc.claims)
			}

			sessions := &endedSessions{}
			err := client.BackChannelLogout(t.Context(), token, sessions.end)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				if tc.later {
					require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
				} else {
					require.ErrorIs(t, err, ErrLogoutTokenInvalid)
				}

				assert.NotContains(t, err.Error(), "secret")
				assert.Empty(t, sessions.tokens)
				assert.Empty(t, replay.asked)
				assert.Empty(t, replay.recorded)

				if token != "" {
					assert.NotContains(t, err.Error(), token)
				}

				return
			}

			require.NoError(t, err)
			require.Len(t, sessions.tokens, 1)
			assert.Len(t, replay.asked, 1)
			assert.Equal(t, replay.asked, replay.recorded)

			ended := sessions.tokens[0]
			assert.Equal(t, 1, ended.Version)
			assert.Equal(t, testIDTokenIssuer, ended.Issuer)
			assert.Equal(t, testIDTokenIssuer, ended.Claims.Issuer())
			assert.NotEmpty(t, ended.Claims.String(claimID))

			for _, member := range []struct{ expected, fallback, have string }{
				{tc.subject, "secret-subject", ended.Subject},
				{tc.session, "secret-session", ended.SessionID},
			} {
				switch member.expected {
				case "":
					assert.Equal(t, member.fallback, member.have)
				case "-":
					assert.Empty(t, member.have)
				default:
					assert.Equal(t, member.expected, member.have)
				}
			}
		})
	}
}

func TestBackChannelLogoutType(t *testing.T) {
	keys := newTestKeys(t)

	testCases := []struct {
		name     string
		have     any
		untyped  bool
		expected error
	}{
		{name: "ShouldAcceptTheType", have: jwtTypeLogout},
		{name: "ShouldAcceptTheTypeWhenUntypedIsAllowed", have: jwtTypeLogout, untyped: true},
		{name: "ShouldRefuseNoType", expected: ErrClaimInvalid},
		{name: "ShouldRefuseATypeOfJWT", have: "JWT", expected: ErrClaimInvalid},
		{name: "ShouldRefuseATypeOfJWTWithTheMediaTypePrefix", have: "application/jwt", expected: ErrClaimInvalid},
		{name: "ShouldAcceptNoTypeWhenUntypedIsAllowed", untyped: true},
		{name: "ShouldAcceptATypeOfJWTWhenUntypedIsAllowed", have: "JWT", untyped: true},
		{name: "ShouldAcceptATypeInLowerCaseWhenUntypedIsAllowed", have: "jwt", untyped: true},
		{name: "ShouldAcceptATypeWithTheMediaTypePrefixWhenUntypedIsAllowed", have: "APPLICATION/JWT", untyped: true},
		{name: "ShouldRefuseAnAccessTokenTypeWhenUntypedIsAllowed", have: jwtTypeAccessToken, untyped: true, expected: ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := newIDTokenClient(t, keys, func(c *Config) { c.AllowUntypedLogoutTokens = tc.untyped })
			sessions := &endedSessions{}

			err := client.BackChannelLogout(t.Context(), signLogoutToken(t, keys, tc.have, nil), sessions.end)

			if tc.expected != nil {
				require.ErrorIs(t, err, tc.expected)
				require.ErrorIs(t, err, ErrLogoutTokenInvalid)
				assert.Empty(t, sessions.tokens)

				return
			}

			require.NoError(t, err)
			assert.Len(t, sessions.tokens, 1)
		})
	}
}

func TestBackChannelLogoutShouldGiveTheContextOfTheCaller(t *testing.T) {
	type key struct{}

	keys := newTestKeys(t)
	replay := &spyReplay{}
	client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })
	ctx := context.WithValue(t.Context(), key{}, "caller")

	require.NoError(t, client.BackChannelLogout(ctx, signLogoutToken(t, keys, jwtTypeLogout, nil), func(actual context.Context, _ LogoutToken) error {
		assert.Equal(t, ctx, actual)

		return nil
	}))

	assert.Equal(t, []context.Context{ctx, ctx}, replay.contexts)
}

func TestBackChannelLogoutErrors(t *testing.T) {
	keys := newTestKeys(t)
	decryption := newDecryptionKeys(t)
	token := signLogoutToken(t, keys, jwtTypeLogout, nil)
	down := errors.New("the keys are down")

	testCases := []struct {
		name      string
		token     string
		configure func(*Config)
		cancel    bool
		err       error
	}{
		{name: "ShouldReturnAFailedDiscovery", err: ErrDiscoveryFailed, configure: func(c *Config) {
			c.Discovery = DiscoveryAuto
			c.Issuer = "https://127.0.0.1:1"
		}},
		{name: "ShouldReturnACancelledDiscovery", cancel: true, err: context.Canceled, configure: func(c *Config) {
			c.Discovery = DiscoveryAuto
			c.Issuer = "https://127.0.0.1:1"
		}},
		{name: "ShouldReturnAnUnusableAlgorithm", err: ErrMetadataUnsupported, configure: func(c *Config) {
			c.Scopes = nil
			c.Metadata.IDTokenSigningAlgValuesSupported = []string{algHS256}
		}},
		{name: "ShouldReturnNoKeys", err: ErrEndpointMissing, configure: func(c *Config) {
			c.Scopes = nil
			c.Keys = nil
		}},
		{name: "ShouldReturnKeysWhichCannotBeObtained", err: down, configure: func(c *Config) {
			c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) { return nil, down })
		}},
		{name: "ShouldReturnFreshKeysWhichCannotBeObtained", err: down, configure: func(c *Config) {
			c.Keys = keySourceFunc(func(_ context.Context, _ string, fresh bool) (*jose.JSONWebKeySet, error) {
				if fresh {
					return nil, down
				}

				return &jose.JSONWebKeySet{}, nil
			})
		}},
		{name: "ShouldReturnDecryptionKeysWhichCannotBeObtained", err: errDecryptionSource, token: seal(t, decryption, token), configure: func(c *Config) {
			encryptedIDToken(decryption)(c)
			c.DecryptionKeys = failingDecryptionKeys()
		}},
		{name: "ShouldReturnNoDecryptionKeys", err: ErrKeysUnavailable, token: seal(t, decryption, token), configure: func(c *Config) {
			encryptedIDToken(decryption)(c)
			c.DecryptionKeys = StaticDecryptionKeys(nil)
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			replay := &spyReplay{}
			client := newIDTokenClient(t, keys, func(c *Config) {
				c.LogoutReplay = replay
				tc.configure(c)
			})

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			if tc.cancel {
				cancel()
			}

			raw := tc.token
			if raw == "" {
				raw = token
			}

			sessions := &endedSessions{}
			err := client.BackChannelLogout(ctx, raw, sessions.end)

			require.ErrorIs(t, err, tc.err)
			assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
			assert.NotContains(t, err.Error(), "secret")
			assert.NotContains(t, err.Error(), raw)
			assert.Empty(t, sessions.tokens)
			assert.Empty(t, replay.asked)
		})
	}

	t.Run("ShouldRefuseAFailedOption", func(t *testing.T) {
		replay := &spyReplay{}
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })
		sessions := &endedSessions{}
		failure := errors.New("option failure")

		err := client.BackChannelLogout(t.Context(), token, sessions.end, func(*backChannelLogoutOptions) error { return failure })
		require.ErrorIs(t, err, failure)
		assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
		assert.Empty(t, sessions.tokens)
		assert.Empty(t, replay.asked)
	})

	t.Run("ShouldRefuseANilFunction", func(t *testing.T) {
		replay := &spyReplay{}
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })

		err := client.BackChannelLogout(t.Context(), token, nil)
		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
		assert.Empty(t, replay.asked)
	})
}

func TestBackChannelLogoutKeys(t *testing.T) {
	keys := newTestKeys(t)

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	setup := func(t *testing.T) (*Client, *testProvider, *testClock, *testServer) {
		provider := newTestProvider(t)
		jwks := newTLSTestServer(t, serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.rsa.Public(), KeyID: "first"}}}))
		clock := &testClock{}

		config := provider.config()
		config.Clock = clock.Now
		config.Metadata.JWKSURI = jwks.URL
		config.HTTPClient = jwks.Client()

		client, err := NewClient(config)
		require.NoError(t, err)

		return client, provider, clock, jwks
	}

	token := func(t *testing.T, provider *testProvider, key *rsa.PrivateKey, kid, id string) string {
		return signLogoutTokenWith(t, jose.JSONWebKey{Key: key, KeyID: kid}, algRS256, jwtTypeLogout, map[string]any{claimIssuer: provider.URL, claimID: id})
	}

	t.Run("ShouldUseRotatedKeys", func(t *testing.T) {
		client, provider, clock, jwks := setup(t)
		sessions := &endedSessions{}

		require.NoError(t, client.BackChannelLogout(t.Context(), token(t, provider, keys.rsa, "first", "one"), sessions.end))

		next := newTLSTestServer(t, serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: rotated.Public(), KeyID: "second"}}}))
		jwks.Config.Handler = next.Config.Handler

		clock.Advance(11 * time.Second)

		require.NoError(t, client.BackChannelLogout(t.Context(), token(t, provider, rotated, "second", "two"), sessions.end))
		assert.Len(t, sessions.tokens, 2)
	})

	t.Run("ShouldFetchOnceForManyUnknownKids", func(t *testing.T) {
		client, provider, _, jwks := setup(t)
		sessions := &endedSessions{}

		for i := range 100 {
			err := client.BackChannelLogout(t.Context(), token(t, provider, rotated, "unknown-"+strconv.Itoa(i), "id"), sessions.end)
			require.ErrorIs(t, err, ErrKeyNotFound)
			require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
		}

		assert.Equal(t, int64(1), jwks.calls.Load())
		assert.Empty(t, sessions.tokens)
	})

	t.Run("ShouldNotRefuseATokenWhenTheServerFails", func(t *testing.T) {
		client, provider, _, jwks := setup(t)
		jwks.Config.Handler = http.NotFoundHandler()

		err := client.BackChannelLogout(t.Context(), token(t, provider, keys.rsa, "first", "one"), (&endedSessions{}).end)
		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
	})
}

func TestBackChannelLogoutShouldPostponeAKeyWhichMayBeNew(t *testing.T) {
	keys := newTestKeys(t)

	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	junk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	serve := func(provider *testProvider, key *rsa.PrivateKey, kid string) {
		provider.handle("/jwks", serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: kid}}}))
	}

	sign := func(t *testing.T, provider *testProvider, key *rsa.PrivateKey, kid, id string) string {
		return signLogoutTokenWith(t, jose.JSONWebKey{Key: key, KeyID: kid}, algRS256, jwtTypeLogout, map[string]any{claimIssuer: provider.URL, claimID: id})
	}

	testCases := []struct {
		name string
		kid  string
		fail bool
		err  error
	}{
		{name: "ShouldWaitForAnUnknownKeyIDAfterAJunkToken", kid: "second", err: ErrKeyNotFound},
		{name: "ShouldWaitForAKeyWithoutAKeyIDAfterAJunkToken", err: ErrSignatureInvalid},
		{name: "ShouldWaitForAnUnknownKeyIDAfterAFailedRequest", kid: "second", fail: true, err: ErrKeyNotFound},
		{name: "ShouldWaitForAKeyWithoutAKeyIDAfterAFailedRequest", fail: true, err: ErrSignatureInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			provider := newTestProvider(t)
			clock := &testClock{}
			sessions := &endedSessions{}

			config := provider.config()
			config.Clock = clock.Now

			client, err := NewClient(config)
			require.NoError(t, err)

			serve(provider, keys.rsa, "first")
			require.NoError(t, client.BackChannelLogout(t.Context(), sign(t, provider, keys.rsa, "first", "one"), sessions.end))
			clock.Advance(11 * time.Second)

			token := sign(t, provider, rotated, tc.kid, "two")

			if tc.fail {
				provider.handle("/jwks", http.NotFound)

				err = client.BackChannelLogout(t.Context(), token, sessions.end)
				require.ErrorIs(t, err, ErrKeysUnavailable)
				require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
			} else {
				err = client.BackChannelLogout(t.Context(), sign(t, provider, junk, "junk", "junk"), sessions.end)
				require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
			}

			serve(provider, rotated, "second")
			clock.Advance(time.Second)

			err = client.BackChannelLogout(t.Context(), token, sessions.end)
			require.ErrorIs(t, err, tc.err)
			require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
			assert.Len(t, sessions.tokens, 1)

			clock.Advance(10 * time.Second)

			require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
			assert.Len(t, sessions.tokens, 2)
		})
	}
}

func TestBackChannelLogoutShouldAcceptATokenAfterADeviceHasFailed(t *testing.T) {
	keys := newTestKeys(t)
	decryption := newDecryptionKeys(t)
	failures := &atomic.Int32{}
	failures.Store(1)

	client := newIDTokenClient(t, keys, func(c *Config) {
		c.IDTokenEncryption = Encryption{Alg: algRSAOAEP, Enc: testEncEnc}
		c.DecryptionKeys = StaticDecryptionKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: failingDevice{opaqueRSA{decryption.rsa}, failures}, KeyID: "rsa"},
		}})
	})

	token := encryptTo(t, algRSAOAEP, testEncEnc, decryption.rsa.Public(), "rsa", signLogoutToken(t, keys, jwtTypeLogout, nil))
	sessions := &endedSessions{}

	err := client.BackChannelLogout(t.Context(), token, sessions.end)
	require.ErrorIs(t, err, ErrDecryptionFailed)
	require.NotErrorIs(t, err, ErrLogoutTokenInvalid)
	assert.EqualError(t, err, "the logout token could not be checked: the token could not be decrypted")
	assert.Empty(t, sessions.tokens)

	require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
	assert.Len(t, sessions.tokens, 1)
}

func TestValidateIDTokenShouldNotShowThatADecryptionKeyMayBeNew(t *testing.T) {
	keys := newTestKeys(t)
	decryption := newDecryptionKeys(t)
	client := newIDTokenClient(t, keys, encryptedIDToken(decryption))
	token := encryptTo(t, testEncAlg, testEncEnc, decryption.ecdsa.Public(), "unknown", signIDToken(t, keys.rsa, algRS256, testClaims(nil)))

	_, err := client.ValidateIDToken(t.Context(), token, IDTokenOptions{Nonce: testNonce})
	require.ErrorIs(t, err, ErrDecryptionFailed)
	assert.EqualError(t, err, "the id token was refused: the token could not be decrypted")
	assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
}

func TestValidateIDTokenShouldNotShowThatAKeyMayBeNew(t *testing.T) {
	keys := newTestKeys(t)

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	client := newIDTokenClient(t, keys, nil)

	_, err = client.ValidateIDToken(t.Context(), signIDToken(t, other, algRS256, testClaims(nil)), IDTokenOptions{Nonce: testNonce})
	require.ErrorIs(t, err, ErrSignatureInvalid)
	assert.EqualError(t, err, "the id token was refused: the token signature is invalid")
	assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
}

func TestBackChannelLogoutShouldLimitTheExpiryOfTheRecord(t *testing.T) {
	keys := newTestKeys(t)
	last := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

	testCases := []struct {
		name     string
		have     float64
		expected time.Time
	}{
		{name: "ShouldKeepAnExpiryBeforeTheLimit", have: float64(last.Unix() - 3600), expected: last.Add(-time.Hour + 2*time.Minute)},
		{name: "ShouldLimitAnExpiryJustBeforeTheLimit", have: float64(last.Unix() - 1), expected: last},
		{name: "ShouldLimit9e15", have: 9e15, expected: last},
		{name: "ShouldLimit1e17", have: 1e17, expected: last},
		{name: "ShouldLimit4e18", have: 4e18, expected: last},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			replay := &spyReplay{}
			client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })

			require.NoError(t, client.BackChannelLogout(t.Context(), signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimExpiry: tc.have}), (&endedSessions{}).end))

			require.Len(t, replay.expires, 1)
			assert.Equal(t, tc.expected, replay.expires[0])

			_, err := json.Marshal(replay.expires[0])
			require.NoError(t, err)
		})
	}
}

func TestBackChannelLogoutShouldTakeTheExpiryBeforeTheCallback(t *testing.T) {
	keys := newTestKeys(t)
	replay := &spyReplay{}
	client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })

	require.NoError(t, client.BackChannelLogout(t.Context(), signLogoutToken(t, keys, jwtTypeLogout, nil), func(_ context.Context, token LogoutToken) error {
		delete(token.Claims, claimExpiry)

		return nil
	}))

	require.Len(t, replay.expires, 1)
	assert.True(t, testNow.Add(4*time.Minute).Equal(replay.expires[0]), replay.expires[0])
}

func TestPostedFormBody(t *testing.T) {
	const secret = "secret-value"

	readers := map[string]func(*http.Request) error{
		"LogoutToken": func(r *http.Request) error {
			_, err := LogoutTokenFromRequest(r)

			return err
		},
		"Callback": func(r *http.Request) error {
			_, _, err := CallbackParameters(r)

			return err
		},
	}

	request := func(body io.Reader) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/", body)
		r.Header.Set(headerContentType, contentTypeForm)

		return r
	}

	for name, read := range readers {
		t.Run("ShouldNotReadBeyondTheLimit"+name, func(t *testing.T) {
			body := &countingReader{}

			require.ErrorIs(t, read(request(body)), ErrResponseTooLarge)
			assert.Equal(t, int64(64<<10+1), body.count)
		})

		t.Run("ShouldRedactAReadError"+name, func(t *testing.T) {
			failure := &url.Error{Op: "read", URL: "https://example.com/?token=" + secret, Err: io.ErrClosedPipe}

			err := read(request(iotest.ErrReader(failure)))
			require.ErrorIs(t, err, io.ErrClosedPipe)
			assert.NotContains(t, err.Error(), secret)
		})
	}
}

func TestBackChannelLogoutReplay(t *testing.T) {
	keys := newTestKeys(t)
	token := signLogoutToken(t, keys, jwtTypeLogout, nil)
	failed := errors.New("it failed")

	t.Run("ShouldRunTheCallbackOnce", func(t *testing.T) {
		client := newIDTokenClient(t, keys, nil)
		sessions := &endedSessions{}

		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		assert.Len(t, sessions.tokens, 1)
	})

	t.Run("ShouldRunTheCallbackAgainAfterAFailure", func(t *testing.T) {
		client := newIDTokenClient(t, keys, nil)
		sessions := &endedSessions{err: failed}

		require.Equal(t, failed, client.BackChannelLogout(t.Context(), token, sessions.end))

		sessions.err = fmt.Errorf("%w: by the application", ErrLogoutTokenInvalid)
		require.Equal(t, sessions.err, client.BackChannelLogout(t.Context(), token, sessions.end))

		sessions.err = nil
		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		assert.Len(t, sessions.tokens, 3)
	})

	t.Run("ShouldNotRecordAfterAFailure", func(t *testing.T) {
		replay := &spyReplay{}
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })

		require.Equal(t, failed, client.BackChannelLogout(t.Context(), token, (&endedSessions{err: failed}).end))
		assert.Len(t, replay.asked, 1)
		assert.Empty(t, replay.recorded)
	})

	t.Run("ShouldRunTheCallbackAgainAfterAPanic", func(t *testing.T) {
		client := newIDTokenClient(t, keys, nil)
		sessions := &endedSessions{}

		require.PanicsWithValue(t, "boom", func() {
			_ = client.BackChannelLogout(t.Context(), token, func(context.Context, LogoutToken) error { panic("boom") })
		})

		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		assert.Len(t, sessions.tokens, 1)
	})

	t.Run("ShouldReturnAFailureToAskTheStore", func(t *testing.T) {
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = &spyReplay{used: true, usedErr: failed} })
		sessions := &endedSessions{}

		err := client.BackChannelLogout(t.Context(), token, sessions.end)
		require.ErrorIs(t, err, failed)
		assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
		assert.NotContains(t, err.Error(), "secret")
		assert.Empty(t, sessions.tokens)
	})

	t.Run("ShouldReturnAFailureToRecord", func(t *testing.T) {
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = &spyReplay{recordErr: failed} })
		sessions := &endedSessions{}

		err := client.BackChannelLogout(t.Context(), token, sessions.end)
		require.ErrorIs(t, err, failed)
		assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
		assert.NotContains(t, err.Error(), "secret")
		assert.Len(t, sessions.tokens, 1)
	})

	t.Run("ShouldSucceedForAUsedTokenWithoutRecording", func(t *testing.T) {
		replay := &spyReplay{used: true}
		client := newIDTokenClient(t, keys, func(c *Config) { c.LogoutReplay = replay })
		sessions := &endedSessions{}

		require.NoError(t, client.BackChannelLogout(t.Context(), token, sessions.end))
		assert.Empty(t, sessions.tokens)
		assert.Empty(t, replay.recorded)
	})

	t.Run("ShouldSeparateClientsWhichShareAStore", func(t *testing.T) {
		replay := newMemoryReplay(func() time.Time { return testNow })
		sessions := &endedSessions{}

		for _, id := range []string{"client", "other", "client", "other"} {
			client := newIDTokenClient(t, keys, func(c *Config) {
				c.ClientID = id
				c.LogoutReplay = replay
			})

			require.NoError(t, client.BackChannelLogout(t.Context(), signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimAudience: id}), sessions.end))
		}

		assert.Len(t, sessions.tokens, 2)
	})

	t.Run("ShouldKeepTheKeyUntilTheTokenHasExpiredForEveryProcess", func(t *testing.T) {
		replay := &spyReplay{}
		client := newIDTokenClient(t, keys, func(c *Config) {
			c.LogoutReplay = replay
			c.Leeway = 30 * time.Second
		})

		require.NoError(t, client.BackChannelLogout(t.Context(), signLogoutToken(t, keys, jwtTypeLogout, map[string]any{claimID: "bWJq"}), (&endedSessions{}).end))

		assert.Equal(t, []string{"bq5lkTZPe0RH__u1cYXPNdIw6poVGx1TLztfHza-fbk"}, replay.recorded)
		require.Len(t, replay.expires, 1)
		assert.True(t, testNow.Add(3*time.Minute).Equal(replay.expires[0]), replay.expires[0])
	})

	t.Run("ShouldNotGiveTwoTokensOneKey", func(t *testing.T) {
		assert.NotEqual(t, replayKey("ab", "c", "d"), replayKey("a", "bc", "d"))
		assert.NotEqual(t, replayKey("a", "bc", "d"), replayKey("a", "b", "cd"))
	})
}

func TestLogoutTokenShouldNotBeAnIDToken(t *testing.T) {
	keys := newTestKeys(t)
	client := newIDTokenClient(t, keys, nil)

	testCases := []struct {
		name string
		typ  any
	}{{name: "ShouldRefuseALogoutType", typ: jwtTypeLogout}, {name: "ShouldRefuseATypeOfJWT", typ: "JWT"}, {name: "ShouldRefuseNoType", typ: nil}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, changes := range []map[string]any{nil, {claimNonce: testNonce}} {
				_, err := client.ValidateIDToken(t.Context(), signLogoutToken(t, keys, tc.typ, changes), IDTokenOptions{SkipNonce: true})
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.NotErrorIs(t, err, ErrLogoutTokenInvalid)
			}
		})
	}
}

func TestLogoutTokenRedaction(t *testing.T) {
	token := LogoutToken{
		Version:   1,
		Issuer:    testIDTokenIssuer + "\n",
		Subject:   "john",
		SessionID: "secret-session",
		Claims:    Claims{claimID: "secret-id", claimSessionID: "secret-session"},
	}

	const expected = "LogoutToken{iss: https://idp.example.com, sub: john}"

	testCases := []struct {
		name string
		have any
	}{{name: "Value", have: token}, {name: "Pointer", have: &token}}

	for _, tc := range testCases {
		t.Run("ShouldRedact"+tc.name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%t", "%10.2v"} {
				assert.Equal(t, expected, fmt.Sprintf(verb, tc.have), verb)
			}

			assert.Equal(t, expected, tc.have.(fmt.Stringer).String())
			assert.Equal(t, expected, tc.have.(fmt.GoStringer).GoString())

			for kind, output := range logged(tc.have) {
				assert.NotContains(t, output, "secret-", kind)
				assert.Contains(t, output, "LogoutToken{", kind)
			}
		})
	}

	t.Run("ShouldMarshalItsMembers", func(t *testing.T) {
		data, err := json.Marshal(token)
		require.NoError(t, err)
		assert.JSONEq(t, `{"version":1,"issuer":"https://idp.example.com\n","subject":"john","session_id":"secret-session","claims":{"jti":"secret-id","sid":"secret-session"}}`, string(data))
	})
}

func FuzzLogoutToken(f *testing.F) {
	keys, err := generateTestKeys()
	require.NoError(f, err)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f, err)

	client := newIDTokenClient(f, keys, func(c *Config) {
		c.IDTokenSigningAlg = algES256
		c.Keys = StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.ecdsa.Public()}}})
		c.LogoutReplay = &spyReplay{}
	})

	claims, err := json.Marshal(testLogoutClaims(map[string]any{claimExpiry: 4102444800}))
	require.NoError(f, err)

	forged, err := json.Marshal(testLogoutClaims(map[string]any{claimExpiry: 4102444800, ClaimSubject: "forged"}))
	require.NoError(f, err)

	valid := signPayload(f, keys.ecdsa, algES256, jwtTypeLogout, claims)

	sessions := &endedSessions{}
	require.NoError(f, client.BackChannelLogout(f.Context(), valid, sessions.end))
	require.Len(f, sessions.tokens, 1)

	expected := sessions.tokens[0]

	for _, seed := range []string{
		"", ".", "..", "a.b.c", "a.b.c.d.e", "eyJhbGciOiJub25lIn0.e30.", `{"payload":"e30","signatures":[]}`,
		valid,
		signPayload(f, other, algES256, jwtTypeLogout, forged),
		signPayload(f, keys.rsa, algRS256, jwtTypeLogout, forged),
		signPayload(f, []byte("0123456789012345678901234567890123456789"), algHS256, jwtTypeLogout, forged),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		sessions := &endedSessions{}

		if err := client.BackChannelLogout(t.Context(), raw, sessions.end); err != nil {
			later := errors.Is(err, ErrKeyNotFound) || errors.Is(err, errUnnamedKey)
			require.NotEqual(t, later, errors.Is(err, ErrLogoutTokenInvalid), err)
			require.Empty(t, sessions.tokens)

			return
		}

		require.Equal(t, []LogoutToken{expected}, sessions.tokens)
	})
}

func testLogoutClaims(changes map[string]any) map[string]any {
	claims := map[string]any{
		claimIssuer:    testIDTokenIssuer,
		ClaimSubject:   "secret-subject",
		claimSessionID: "secret-session",
		claimAudience:  "client",
		claimExpiry:    testNow.Add(2 * time.Minute).Unix(),
		claimIssuedAt:  testNow.Unix(),
		claimID:        "secret-id",
		claimEvents:    map[string]any{eventBackChannelLogout: map[string]any{}},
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

func signLogoutToken(t testing.TB, keys testKeys, typ any, changes map[string]any) string {
	t.Helper()

	return signLogoutTokenWith(t, keys.rsa, algRS256, typ, changes)
}

func signLogoutTokenWith(t testing.TB, key any, alg SigningAlg, typ any, changes map[string]any) string {
	t.Helper()

	payload, err := json.Marshal(testLogoutClaims(changes))
	require.NoError(t, err)

	return signPayload(t, key, alg, typ, payload)
}

type spyReplay struct {
	used               bool
	usedErr, recordErr error

	contexts []context.Context
	asked    []string
	recorded []string
	expires  []time.Time
}

func (s *spyReplay) Used(ctx context.Context, key string) (bool, error) {
	s.contexts = append(s.contexts, ctx)
	s.asked = append(s.asked, key)

	return s.used, s.usedErr
}

func (s *spyReplay) Record(ctx context.Context, key string, expires time.Time) error {
	s.contexts = append(s.contexts, ctx)
	s.recorded = append(s.recorded, key)
	s.expires = append(s.expires, expires)

	return s.recordErr
}

type endedSessions struct {
	tokens []LogoutToken
	err    error
}

func (e *endedSessions) end(_ context.Context, token LogoutToken) error {
	e.tokens = append(e.tokens, token)

	return e.err
}

type failingDevice struct {
	opaqueRSA

	failures *atomic.Int32
}

func (d failingDevice) DecryptKey(encrypted []byte, header jose.Header) ([]byte, error) {
	if d.failures.Add(-1) >= 0 {
		return nil, errors.New("secret-device is busy")
	}

	return d.opaqueRSA.DecryptKey(encrypted, header)
}

type countingReader struct{ count int64 }

func (r *countingReader) Read(p []byte) (int, error) {
	remaining := int64(1<<20) - r.count
	if remaining <= 0 {
		return 0, io.EOF
	}

	p = p[:min(int64(len(p)), remaining)]

	for i := range p {
		p[i] = 'a'
	}

	r.count += int64(len(p))

	return len(p), nil
}
