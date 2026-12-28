// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResultClaimLocations(t *testing.T) {
	idToken, userInfo, both, none := ClaimLocations{IDToken: true}, ClaimLocations{UserInfo: true}, ClaimLocations{IDToken: true, UserInfo: true}, ClaimLocations{}
	all := []string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeAddress, ScopePhone}
	access, refresh := Token{AccessToken: "a"}, Token{RefreshToken: "a"}

	testCases := []struct {
		name      string
		scopes    []string
		token     Token
		requested RequestedClaims
		have      []string
		expected  ClaimLocations
	}{
		// OpenID Connect Core 1.0 Section 5.4.
		{name: "ShouldHaveTheClaimsOfScopesInTheUserInfo", scopes: all, token: access, have: []string{
			"name", "family_name", "given_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate",
			"zoneinfo", "locale", "updated_at", "email", "email_verified", "address", "phone_number", "phone_number_verified",
		}, expected: userInfo},
		{name: "ShouldHaveTheClaimsOfScopesInTheIDTokenWithoutAnAccessToken", scopes: all, have: []string{"name", "email", "address", "phone_number"}, expected: idToken},
		{name: "ShouldHaveTheClaimsOfScopesInTheUserInfoAfterARefresh", scopes: all, token: refresh, have: []string{"name", "email"}, expected: userInfo},
		{name: "ShouldReadDelimitedScopes", scopes: []string{"openid email"}, token: access, have: []string{"email"}, expected: userInfo},
		{name: "ShouldNotHaveTheClaimsOfAScopeWhichWasNotRequested", scopes: []string{ScopeOpenID, ScopeEmail}, token: access, have: []string{"name", "phone_number", "address"}, expected: none},
		{name: "ShouldNotKnowAnUnspecifiedClaim", scopes: all, token: access, have: []string{"groups", "", "Email"}, expected: none},

		// OpenID Connect Core 1.0 Section 2.
		{name: "ShouldHaveTheClaimsOfTheIDTokenThere", scopes: all, token: access, have: []string{
			"iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "azp", "at_hash", "c_hash", "s_hash", "sid",
		}, expected: idToken},

		// OpenID Connect Core 1.0 Section 5.3.2.
		{name: "ShouldHaveTheSubjectInBoth", scopes: []string{ScopeOpenID}, token: access, have: []string{"sub"}, expected: both},
		{name: "ShouldHaveTheSubjectInTheIDTokenWithoutAnAccessToken", scopes: []string{ScopeOpenID}, have: []string{"sub"}, expected: idToken},

		// OpenID Connect Core 1.0 Section 5.5.
		{name: "ShouldHaveARequestedClaimInTheIDToken", scopes: []string{ScopeOpenID}, token: access, requested: RequestedClaims{IDToken: []string{"email", "groups"}}, have: []string{"email", "groups"}, expected: idToken},
		{name: "ShouldHaveARequestedClaimInTheUserInfo", scopes: []string{ScopeOpenID}, token: access, requested: RequestedClaims{UserInfo: []string{"email", "groups"}}, have: []string{"email", "groups"}, expected: userInfo},
		{name: "ShouldAddTheIDTokenToTheUserInfoOfAScope", scopes: all, token: access, requested: RequestedClaims{IDToken: []string{"email"}}, have: []string{"email"}, expected: both},
		{name: "ShouldNotMoveTheOtherClaimsOfAScope", scopes: all, token: access, requested: RequestedClaims{IDToken: []string{"email"}}, have: []string{"name", "email_verified"}, expected: userInfo},
		{name: "ShouldAddTheUserInfoToAClaimOfTheIDToken", scopes: all, token: access, requested: RequestedClaims{UserInfo: []string{"acr"}}, have: []string{"acr"}, expected: both},
		{name: "ShouldHaveNoUserInfoWithoutAnAccessToken", scopes: []string{ScopeOpenID}, requested: RequestedClaims{UserInfo: []string{"email"}}, have: []string{"email"}, expected: none},

		// OpenID Connect Core 1.0 Section 5.2.
		{name: "ShouldIgnoreTheLanguageOfAClaim", scopes: all, token: access, have: []string{"name#de", "family_name#ja-Kana-JP"}, expected: userInfo},
		{name: "ShouldIgnoreTheLanguageOfARequest", scopes: []string{ScopeOpenID}, token: access, requested: RequestedClaims{IDToken: []string{"website#de"}}, have: []string{"website", "website#de"}, expected: idToken},

		{name: "ShouldHaveNoneWithoutOpenID", scopes: []string{ScopeEmail}, token: access, requested: RequestedClaims{IDToken: []string{"email"}}, have: []string{"email", "sub"}, expected: none},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := &Result{Scopes: tc.scopes, Token: tc.token, RequestedClaims: tc.requested}

			for _, name := range tc.have {
				assert.Equal(t, tc.expected, result.ClaimLocations(name), name)
			}
		})
	}
}

func TestRequestedClaims(t *testing.T) {
	// The example of OpenID Connect Core 1.0 Section 5.5.
	const example = `{"userinfo":{"given_name":{"essential":true},"nickname":null,"email":{"essential":true},"email_verified":{"essential":true},"picture":null,"http://example.info/claims/groups":null},"id_token":{"auth_time":{"essential":true},"acr":{"values":["urn:mace:incommon:iap:silver"]}}}`

	testCases := []struct {
		name     string
		have     string
		expected RequestedClaims
	}{
		{name: "ShouldReadTheExample", have: example, expected: RequestedClaims{
			IDToken:  []string{"acr", "auth_time"},
			UserInfo: []string{"email", "email_verified", "given_name", "http://example.info/claims/groups", "nickname", "picture"},
		}},
		{name: "ShouldReadNothing"},
		{name: "ShouldReadAnEmptyObject", have: `{}`},
		{name: "ShouldReadNullMembers", have: `{"id_token":null,"userinfo":null}`},
		{name: "ShouldIgnoreAMemberOfAWrongType", have: `{"id_token":{"email":null},"userinfo":1}`, expected: RequestedClaims{IDToken: []string{"email"}}},
		{name: "ShouldIgnoreOtherMembers", have: `{"other":{"email":null}}`},
		{name: "ShouldIgnoreWhatIsNotAnObject", have: `[]`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, readRequestedClaims(tc.have))
		})
	}
}

func TestClaimLocationsAfterALogin(t *testing.T) {
	expected := RequestedClaims{IDToken: []string{ClaimEmail}, UserInfo: []string{"groups"}}

	testCases := []struct {
		name string
		have AuthorizeOption
	}{
		{name: "WithClaims", have: WithClaims(ClaimsRequest{IDToken: map[string]ClaimRequest{ClaimEmail: {}}, UserInfo: map[string]ClaimRequest{"groups": {}}})},
		{name: "WithParameter", have: WithParameter(paramClaims, `{"id_token":{"email":null},"userinfo":{"groups":null}}`)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, func(c *Config) { c.Scopes = []string{ScopeOpenID, ScopeEmail} })
			state := reload(t, test.authorize(t, tc.have))
			assert.Equal(t, expected, state.RequestedClaims)

			test.respond(http.StatusOK, test.tokens(t, state, nil))

			result, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
			require.NoError(t, err)

			stored := reload(t, *result)
			assert.Equal(t, expected, stored.RequestedClaims)
			assert.Equal(t, ClaimLocations{IDToken: true, UserInfo: true}, stored.ClaimLocations(ClaimEmail))
			assert.Equal(t, ClaimLocations{UserInfo: true}, stored.ClaimLocations(ClaimEmailVerified))
			assert.Equal(t, ClaimLocations{UserInfo: true}, stored.ClaimLocations("groups"))

			copied := result.clone()
			copied.RequestedClaims.IDToken[0] = "other"

			assert.Equal(t, expected, result.RequestedClaims)
		})
	}
}
