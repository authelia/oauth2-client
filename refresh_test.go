// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestRefresh(t *testing.T) {
	t.Run("ShouldRefreshAndRotate", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil, WithScopes(ScopeOpenID, "profile"), WithResources(testResourceA, testResourceB))
		before := snapshot(t, result)

		members := test.refreshed(t, result, map[string]any{paramScope: ScopeOpenID, "custom": "value"})
		test.respond(http.StatusOK, members)

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		authTime := testNow.Unix() - 30

		assert.Equal(t, 1, refreshed.Version)
		assert.Equal(t, test.provider.URL, refreshed.Issuer)
		assert.Equal(t, "client", refreshed.ClientID)
		assert.Equal(t, Token{
			AccessToken:  testNewAccessToken,
			TokenType:    tokenTypeBearer,
			RefreshToken: testNewRefresh,
			Expiry:       testNow.Add(time.Minute),
			Scopes:       []string{ScopeOpenID},
			Extra:        map[string]any{"custom": "value"},
		}, refreshed.Token)
		require.NotNil(t, refreshed.IDToken)
		assert.Equal(t, members[paramIDToken], refreshed.IDToken.Raw)
		assert.Equal(t, result.Nonce, refreshed.Nonce)
		assert.Equal(t, &authTime, refreshed.AuthTime)
		assert.Equal(t, []string{ScopeOpenID, "profile"}, refreshed.Scopes)
		assert.Equal(t, []string{ScopeOpenID, "profile"}, refreshed.GrantedScopes)
		assert.Equal(t, []string{testResourceA, testResourceB}, refreshed.Resources)

		require.Len(t, test.token.requests, 1)
		assert.Equal(t, http.MethodPost, test.token.requests[0].method)
		assert.Equal(t, url.Values{
			paramGrantType:    {grantTypeRefreshToken},
			paramRefreshToken: {testRefresh},
			paramResource:     {testResourceA, testResourceB},
		}, test.token.requests[0].form)
		assert.Equal(t, []string{methodClientSecretBasic}, test.token.used())

		assert.Equal(t, before, snapshot(t, result), "the input is unchanged")
		scramble(refreshed)
		assert.Equal(t, before, snapshot(t, result), "nothing is shared with the input")
	})

	t.Run("ShouldKeepWhatTheResponseDoesNotHave", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil, WithScopes(ScopeOpenID, "profile"))
		result.IDToken.Claims["groups"] = []string{"admins"}
		result.GrantedScopes = []string{ScopeOpenID}
		result.Token.Extra = map[string]any{"old": "value"}
		before := snapshot(t, result)

		for _, refreshToken := range []any{nil, ""} {
			test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramRefreshToken: refreshToken, paramIDToken: nil, paramExpiresIn: nil}))

			refreshed, err := test.client.Refresh(t.Context(), result)
			require.NoError(t, err)

			assert.Equal(t, Token{AccessToken: testNewAccessToken, TokenType: tokenTypeBearer, RefreshToken: testRefresh, Scopes: []string{ScopeOpenID}}, refreshed.Token)
			assert.Equal(t, result.IDToken.Raw, refreshed.IDToken.Raw)
			assert.Equal(t, "john", refreshed.IDToken.Claims.Subject())
			assert.Equal(t, result.Nonce, refreshed.Nonce)
			assert.Equal(t, result.AuthTime, refreshed.AuthTime)

			scramble(refreshed)
			assert.Equal(t, before, snapshot(t, result), "nothing is shared with the input")
		}
	})

	t.Run("ShouldCompareTheIDToken", func(t *testing.T) {
		now := testNow.Unix()

		testCases := []struct {
			name    string
			signIn  map[string]any
			result  func(result *Result)
			members map[string]any
			claims  map[string]any
			claim   string
		}{
			{name: "ShouldAcceptTheSameClaims"},
			{name: "ShouldAcceptNoAuthTime", claims: map[string]any{ClaimAuthTime: nil}},
			{name: "ShouldAcceptNoNonce", claims: map[string]any{claimNonce: nil}},
			{name: "ShouldAcceptAFractionOfTheAuthTime", claims: map[string]any{ClaimAuthTime: float64(now-30) + 0.5}},
			{name: "ShouldAcceptAnAuthTimeWhenThereWasNone", result: func(r *Result) { r.AuthTime = nil }, claims: map[string]any{ClaimAuthTime: now - 5}},
			{name: "ShouldAcceptANonceWhenThereWasNone", result: func(r *Result) { r.Nonce = "" }, claims: map[string]any{claimNonce: "another"}},
			{
				name:   "ShouldAcceptTheAudienceInAnotherOrder",
				signIn: map[string]any{claimAudience: []string{"client", "other"}, claimAuthorizedParty: "client"},
				claims: map[string]any{claimAudience: []string{"other", "client", "other"}, claimAuthorizedParty: "client"},
			},
			{name: "ShouldAcceptAMatchingAccessTokenHash", members: map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer}, claims: map[string]any{claimAccessTokenHash: testAccessHash}},
			{name: "ShouldRefuseAnotherAccessTokenHash", claims: map[string]any{claimAccessTokenHash: testAccessHash}, claim: claimAccessTokenHash},
			{name: "ShouldRefuseAnotherSubject", claims: map[string]any{ClaimSubject: "jane"}, claim: ClaimSubject},
			{name: "ShouldRefuseAnAddedAudience", claims: map[string]any{claimAudience: []string{"client", "other"}, claimAuthorizedParty: "client"}, claim: claimAudience},
			{
				name:   "ShouldRefuseARemovedAudience",
				signIn: map[string]any{claimAudience: []string{"client", "other"}, claimAuthorizedParty: "client"},
				claim:  claimAudience,
			},
			{name: "ShouldRefuseAnotherAuthTime", claims: map[string]any{ClaimAuthTime: now - 29}, claim: ClaimAuthTime},
			{name: "ShouldRefuseAnUnreadableAuthTime", claims: map[string]any{ClaimAuthTime: "yesterday"}, claim: ClaimAuthTime},
			{name: "ShouldRefuseAnUnreadableAuthTimeWhenThereWasNone", result: func(r *Result) { r.AuthTime = nil }, claims: map[string]any{ClaimAuthTime: "yesterday"}, claim: ClaimAuthTime},
			{name: "ShouldRefuseAnotherNonce", claims: map[string]any{claimNonce: "another"}, claim: claimNonce},
			{name: "ShouldRefuseANonceWhichIsNotAString", claims: map[string]any{claimNonce: 1}, claim: claimNonce},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newRefreshTest(t, func(c *Config) { c.TrustedAudiences = []string{"other"} })
				result := test.signIn(t, tc.signIn)

				if tc.result != nil {
					tc.result(result)
				}

				before := snapshot(t, result)

				members := test.refreshed(t, result, tc.members)
				members[paramIDToken] = test.idToken(t, result, tc.claims)
				test.respond(http.StatusOK, members)

				refreshed, err := test.client.Refresh(t.Context(), result)

				assert.Equal(t, before, snapshot(t, result))

				if tc.claim == "" {
					require.NoError(t, err)
					assert.Equal(t, members[paramIDToken], refreshed.IDToken.Raw)
					assert.Equal(t, result.AuthTime, refreshed.AuthTime)
					assert.Equal(t, result.Nonce, refreshed.Nonce)

					return
				}

				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.ErrorContains(t, err, "the id token was refused: ")
				assert.Nil(t, refreshed)
				assert.Contains(t, err.Error(), "'"+tc.claim+"' claim")

				for _, value := range []string{"john", "jane", "other", "another", "yesterday", testNewRefresh, testRefresh, testNewAccessToken} {
					assert.NotContains(t, err.Error(), value)
				}
			})
		}
	})

	t.Run("ShouldRefuseAnInvalidIDToken", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil)

		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: "not-a-jwt"}))

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, ErrSignatureInvalid)
		assert.Nil(t, refreshed)
	})

	t.Run("ShouldIgnoreAnIDTokenOfPlainOAuth2", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) {
			c.Scopes = []string{"repo"}
			c.Keys = failingKeys{err: errors.New("no keys")}
		})

		result := test.client.ResultFromRefreshToken(testRefresh)
		test.respond(http.StatusOK, map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: "not-a-jwt"})

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		assert.Nil(t, refreshed.IDToken)
		assert.Nil(t, refreshed.AuthTime)
		assert.Equal(t, testRefresh, refreshed.Token.RefreshToken)
		assert.Equal(t, url.Values{paramGrantType: {grantTypeRefreshToken}, paramRefreshToken: {testRefresh}}, test.token.requests[0].form)
	})

	t.Run("ShouldReturnAServerError", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil)
		before := snapshot(t, result)

		test.respond(http.StatusBadRequest, map[string]any{paramError: errorInvalidGrant, paramErrorDescription: "re\nvoked"})

		refreshed, err := test.client.Refresh(t.Context(), result)
		assert.Nil(t, refreshed)

		var serverErr *ServerError

		require.ErrorAs(t, err, &serverErr)
		assert.Equal(t, EndpointToken, serverErr.Endpoint)
		assert.Equal(t, errorInvalidGrant, serverErr.Code)
		assert.Equal(t, "revoked", serverErr.Description)
		assert.NotContains(t, err.Error(), testRefresh)
		assert.Equal(t, before, snapshot(t, result))
		assert.Len(t, test.token.requests, 1)
	})

	t.Run("ShouldNotRepeatAFailedRequest", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) })
		result := test.client.ResultFromRefreshToken(testRefresh)

		test.respond(http.StatusServiceUnavailable, map[string]any{})

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.Error(t, err)
		assert.Nil(t, refreshed)
		assert.Len(t, test.token.requests, 1)
	})

	t.Run("ShouldSendTheTokenAgainForTheSecondMethod", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) })
		result := test.client.ResultFromRefreshToken(testRefresh)

		test.token.responses = []http.HandlerFunc{respondUnauthorized, serveJSON(http.StatusOK, test.refreshed(t, result, nil))}

		_, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		require.Len(t, test.token.requests, 2)
		assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost}, test.token.used())

		for _, request := range test.token.requests {
			assert.Equal(t, testRefresh, request.form.Get(paramRefreshToken))
		}
	})

	t.Run("ShouldNotSendTheTokenWithoutTheKeys", func(t *testing.T) {
		jwks := newTestJWKS(t)
		test := newRefreshTest(t, func(c *Config) {
			c.Keys = jwks.source()
			c.Metadata.JWKSURI = jwks.URL
		})
		jwks.serveKeys(jose.JSONWebKey{Key: test.keys.rsa.Public()})

		result := test.signIn(t, nil)
		test.respond(http.StatusOK, test.refreshed(t, result, nil))

		jwks.clock.Advance(2 * time.Hour)
		jwks.respond(serveBody(http.StatusServiceUnavailable, ""))

		refreshed, err := test.client.Refresh(t.Context(), result)

		var serverErr *ServerError

		require.ErrorAs(t, err, &serverErr)
		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.Equal(t, EndpointJWKS, serverErr.Endpoint)
		assert.Nil(t, refreshed)
		assert.Empty(t, test.token.requests)

		jwks.serveKeys(jose.JSONWebKey{Key: test.keys.rsa.Public()})

		refreshed, err = test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, testNewRefresh, refreshed.Token.RefreshToken)
		assert.Len(t, test.token.requests, 1)
	})

	t.Run("ShouldUseOneVersionOfTheMetadata", func(t *testing.T) {
		var (
			test      refreshTest
			endpoints []string
		)

		test = newRefreshTest(t, func(c *Config) {
			keys := c.Keys
			c.Keys = keySourceFunc(func(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
				metadata := test.provider.metadata()
				metadata[metadataTokenEndpoint] = test.provider.URL + "/newer"
				test.provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, metadata))

				if err := test.client.RefreshMetadata(ctx); err != nil {
					return nil, err
				}

				return keys.Keys(ctx, uri, fresh)
			})
			c.Auth = authFunc(func(req *AuthRequest) error {
				endpoints = append(endpoints, req.TokenEndpoint)

				return nil
			})
		})

		result := test.client.ResultFromRefreshToken(testRefresh, WithResultScopes(ScopeOpenID))
		test.respond(http.StatusOK, test.refreshed(t, result, nil))

		_, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		assert.Equal(t, []string{test.provider.URL + "/token"}, endpoints)
		assert.Len(t, test.token.requests, 1)
	})

	t.Run("ShouldCheckBeforeTheTokenIsSent", func(t *testing.T) {
		keysFailed := errors.New("no keys")

		earlier := func(changes map[string]any) func(result *Result) {
			return func(result *Result) {
				result.IDToken = &IDToken{}

				if changes == nil {
					return
				}

				result.IDToken.Claims = Claims{claimIssuer: result.Issuer, ClaimSubject: "john", claimAudience: "client"}

				for name, value := range changes {
					if value == nil {
						delete(result.IDToken.Claims, name)
					} else {
						result.IDToken.Claims[name] = value
					}
				}
			}
		}
		withoutOpenID := func(c *Config) { c.Scopes = []string{"profile"} }

		testCases := []struct {
			name     string
			document func(document map[string]any)
			config   func(c *Config)
			result   func(result *Result)
			none     bool
			opts     []RefreshOption
			err      error
		}{
			{name: "ShouldRefuseNoResult", none: true, err: ErrResultInvalid},
			{name: "ShouldRefuseAnotherClient", result: func(r *Result) { r.ClientID = "other" }, err: ErrResultInvalid},
			{name: "ShouldRefuseAnotherIssuer", result: func(r *Result) { r.Issuer = "https://other.example.com" }, err: ErrResultInvalid},
			{name: "ShouldRefuseNoRefreshToken", result: func(r *Result) { r.Token.RefreshToken = "" }, err: ErrRefreshTokenMissing},
			{name: "ShouldRefuseAnOption", opts: []RefreshOption{WithResources("relative")}, err: ErrOptionInvalid},
			{
				name:     "ShouldRefuseNoUsableAlgorithm",
				document: func(d map[string]any) { d[metadataIDTokenSigningAlgValuesSupported] = []string{algHS256} },
				config:   withoutOpenID,
				err:      ErrMetadataUnsupported,
			},
			{
				name:     "ShouldRefuseNoKeys",
				document: func(d map[string]any) { delete(d, metadataJWKSURI) },
				config: func(c *Config) {
					withoutOpenID(c)
					c.Keys = nil
				},
				err: ErrEndpointMissing,
			},
			{name: "ShouldRefuseKeysWhichFail", config: func(c *Config) { c.Keys = failingKeys{err: keysFailed} }, err: keysFailed},
			{
				name:   "ShouldLoadTheKeysForAnIDTokenWithoutTheScope",
				config: func(c *Config) { c.Keys = failingKeys{err: keysFailed} },
				result: func(r *Result) {
					r.Scopes = nil
					r.IDToken = &IDToken{Claims: Claims{claimIssuer: r.Issuer, ClaimSubject: "john", claimAudience: "client"}}
				},
				err: keysFailed,
			},
			{name: "ShouldRefuseANonceWithoutAnIDToken", result: func(r *Result) { r.Nonce = "n" }, err: ErrResultInvalid},
			{name: "ShouldRefuseAnAuthTimeWithoutAnIDToken", result: func(r *Result) { r.AuthTime = new(int64(0)) }, err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenWithoutClaims", result: earlier(nil), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenOfAnotherIssuer", result: earlier(map[string]any{claimIssuer: "https://other.example.com"}), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenWithoutASubject", result: earlier(map[string]any{ClaimSubject: nil}), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenWithAnEmptySubject", result: earlier(map[string]any{ClaimSubject: ""}), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenWithASubjectWhichIsNotAString", result: earlier(map[string]any{ClaimSubject: 1}), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenWithoutAnAudience", result: earlier(map[string]any{claimAudience: nil}), err: ErrResultInvalid},
			{name: "ShouldRefuseAnEarlierTokenForAnotherClient", result: earlier(map[string]any{claimAudience: "other"}), err: ErrResultInvalid},
			{
				name:     "ShouldRefuseNoTokenEndpoint",
				document: func(d map[string]any) { delete(d, metadataTokenEndpoint) },
				err:      ErrEndpointMissing,
			},
			{name: "ShouldRefuseFailedDiscovery", document: func(d map[string]any) { d[metadataIssuer] = "https://other.example.com" }, err: ErrDiscoveryFailed},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newRefreshTest(t, tc.config)
				provider := test.provider

				if tc.document != nil {
					document := provider.metadata()
					tc.document(document)

					provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))
					provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, document))
				}

				result := test.client.ResultFromRefreshToken(testRefresh, WithResultScopes(ScopeOpenID))

				if tc.result != nil {
					tc.result(result)
				}

				if tc.none {
					result = nil
				}

				refreshed, err := test.client.Refresh(t.Context(), result, tc.opts...)
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, refreshed)
				assert.Empty(t, test.token.requests)
			})
		}
	})
}

func TestRefreshOptions(t *testing.T) {
	const testResourceC = "https://c.example.com/api"

	testCases := []struct {
		name     string
		opts     []RefreshOption
		scope    []string
		resource []string
		granted  []string
		response string
	}{
		{name: "ShouldSendTheStoredResources", resource: []string{testResourceA}, granted: []string{ScopeOpenID, "email", "address"}},
		{
			name:     "ShouldSendNarrowedScopes",
			opts:     []RefreshOption{WithScopes("openid address", "", "email")},
			scope:    []string{"openid address email"},
			resource: []string{testResourceA},
			granted:  []string{ScopeOpenID, "address", "email"},
		},
		{
			name:     "ShouldPreferTheScopesOfTheResponse",
			opts:     []RefreshOption{WithScopes(ScopeOpenID, "email")},
			scope:    []string{"openid email"},
			resource: []string{testResourceA},
			response: ScopeOpenID,
			granted:  []string{ScopeOpenID},
		},
		{
			name:     "ShouldUseTheLastScopes",
			opts:     []RefreshOption{WithScopes("address"), WithScopes("email")},
			scope:    []string{"email"},
			resource: []string{testResourceA},
			granted:  []string{"email"},
		},
		{
			name:     "ShouldSendNoScopeForEmptyValues",
			opts:     []RefreshOption{WithScopes("", " ")},
			resource: []string{testResourceA},
			granted:  []string{ScopeOpenID, "email", "address"},
		},
		{
			name:     "ShouldReplaceTheResources",
			opts:     []RefreshOption{WithResources(testResourceB, ""), WithResources(testResourceC)},
			resource: []string{testResourceB, testResourceC},
			granted:  []string{ScopeOpenID, "email", "address"},
		},
		{
			name:     "ShouldKeepTheStoredResourcesForEmptyValues",
			opts:     []RefreshOption{WithResources("")},
			resource: []string{testResourceA},
			granted:  []string{ScopeOpenID, "email", "address"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, nil)
			result := test.signIn(t, nil, WithScopes(ScopeOpenID, "profile", "email"), WithResources(testResourceA))
			result.GrantedScopes = []string{ScopeOpenID, "email", "address"}
			result.Token.Scopes = []string{ScopeOpenID}

			members := test.refreshed(t, result, nil)
			if tc.response != "" {
				members[paramScope] = tc.response
			}

			test.respond(http.StatusOK, members)

			refreshed, err := test.client.Refresh(t.Context(), result, tc.opts...)
			require.NoError(t, err)

			assert.Equal(t, tc.scope, test.token.requests[0].form[paramScope])
			assert.Equal(t, tc.resource, test.token.requests[0].form[paramResource])
			assert.Equal(t, tc.granted, refreshed.Token.Scopes)
			assert.Equal(t, []string{ScopeOpenID, "profile", "email"}, refreshed.Scopes)
			assert.Equal(t, []string{ScopeOpenID, "email", "address"}, refreshed.GrantedScopes)
			assert.Equal(t, []string{testResourceA}, refreshed.Resources)
		})
	}

	t.Run("ShouldCopyTheValues", func(t *testing.T) {
		scopes, resources := []string{ScopeOpenID}, []string{testResourceB}
		opts := []RefreshOption{WithScopes(scopes...), WithResources(resources...)}
		scopes[0], resources[0] = "changed", "changed"

		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)
		test.respond(http.StatusOK, test.refreshed(t, result, nil))

		refreshed, err := test.client.Refresh(t.Context(), result, opts...)
		require.NoError(t, err)

		assert.Equal(t, []string{ScopeOpenID}, test.token.requests[0].form[paramScope])
		assert.Equal(t, []string{testResourceB}, test.token.requests[0].form[paramResource])

		refreshed.Token.Scopes[0] = "changed"
		_, err = test.client.Refresh(t.Context(), result, opts...)
		require.NoError(t, err)
		assert.Equal(t, []string{ScopeOpenID}, test.token.requests[1].form[paramScope])
	})

	t.Run("ShouldRefuseAResourceWithAFragment", func(t *testing.T) {
		test := newRefreshTest(t, nil)

		_, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh), WithResources(testResourceA+"#"))
		require.ErrorIs(t, err, ErrOptionInvalid)
		assert.Empty(t, test.token.requests)
	})
}

func TestRefreshShouldOnlyAskForGrantedScopes(t *testing.T) {
	testCases := []struct {
		name    string
		granted []string
		allow   bool
		have    []string
		err     error
	}{
		{name: "ShouldAcceptAGrantedScope", granted: []string{ScopeOpenID, "email"}, have: []string{"email"}},
		{name: "ShouldRefuseAnotherScope", granted: []string{ScopeOpenID, "email"}, have: []string{"email", "profile"}, err: ErrOptionInvalid},
		{name: "ShouldRefuseAnotherCase", granted: []string{ScopeOpenID, "email"}, have: []string{"Email"}, err: ErrOptionInvalid},
		{name: "ShouldRefuseEveryScopeWhenNoneWasGranted", granted: []string{}, have: []string{"email"}, err: ErrOptionInvalid},
		{name: "ShouldAcceptAnotherScopeWhenAllowed", granted: []string{ScopeOpenID}, allow: true, have: []string{"profile"}},
		{name: "ShouldAcceptEveryScopeWhenTheGrantIsNotKnown", have: []string{"profile"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, func(c *Config) { c.AllowUngrantedScopes = tc.allow })
			result := test.signIn(t, nil)
			result.GrantedScopes = tc.granted
			test.respond(http.StatusOK, test.refreshed(t, result, nil))

			_, err := test.client.Refresh(t.Context(), result, WithScopes(tc.have...))
			require.ErrorIs(t, err, tc.err)

			if tc.err != nil {
				assert.Empty(t, test.token.requests)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.have, test.token.requests[0].form[paramScope])
		})
	}
}

func TestRefreshGrantedScopes(t *testing.T) {
	refresh := func(t *testing.T, test refreshTest, result *Result, scope any, opts ...RefreshOption) *Result {
		t.Helper()

		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramScope: scope, paramIDToken: nil}))

		before := snapshot(t, result)

		refreshed, err := test.client.Refresh(t.Context(), result, opts...)
		require.NoError(t, err)

		var loaded Result

		require.NoError(t, json.Unmarshal([]byte(snapshot(t, refreshed)), &loaded))
		assert.Equal(t, refreshed.GrantedScopes, loaded.GrantedScopes, "empty and nil survive json")
		assert.Equal(t, refreshed.Token.Scopes, loaded.Token.Scopes)

		copied := loaded

		scramble(refreshed)
		assert.Equal(t, before, snapshot(t, result), "nothing is shared with the input")

		return &copied
	}

	original := []string{ScopeOpenID, "profile", "email"}

	t.Run("ShouldReportTheOriginalGrantAfterNarrowedScopes", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil, WithScopes(original...))

		narrowed := refresh(t, test, result, nil, WithScopes(ScopeOpenID))
		assert.Equal(t, []string{ScopeOpenID}, narrowed.Token.Scopes)
		assert.Equal(t, original, narrowed.GrantedScopes)

		plain := refresh(t, test, narrowed, nil)
		assert.Equal(t, original, plain.Token.Scopes)
		assert.Equal(t, original, plain.GrantedScopes)
	})

	t.Run("ShouldReportTheOriginalGrantAfterNarrowedResources", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil, WithScopes(original...))

		narrowed := refresh(t, test, result, ScopeOpenID, WithResources(testResourceA))
		assert.Equal(t, []string{ScopeOpenID}, narrowed.Token.Scopes)
		assert.Equal(t, original, narrowed.GrantedScopes)

		plain := refresh(t, test, narrowed, nil)
		assert.Equal(t, original, plain.Token.Scopes)
	})

	t.Run("ShouldShareNothingBetweenTheTokenAndTheGrant", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.signIn(t, nil, WithScopes(original...))

		assert.Equal(t, original, result.GrantedScopes)
		result.Token.Scopes[0] = "changed"
		assert.Equal(t, original, result.GrantedScopes, "after the callback")

		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: nil}))

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		refreshed.Token.Scopes[0] = "changed"
		assert.Equal(t, original, refreshed.GrantedScopes, "after a refresh")

		bare := test.client.ResultFromRefreshToken(testRefresh)
		test.respond(http.StatusOK, test.refreshed(t, bare, map[string]any{paramIDToken: nil, paramScope: ScopeOpenID}))

		refreshed, err = test.client.Refresh(t.Context(), bare)
		require.NoError(t, err)

		refreshed.Token.Scopes[0] = "changed"
		assert.Equal(t, []string{ScopeOpenID}, refreshed.GrantedScopes, "after it is first set")
	})

	t.Run("ShouldSetTheGrantOfABareToken", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)

		assert.Nil(t, result.GrantedScopes)

		unknown := refresh(t, test, result, nil)
		assert.Nil(t, unknown.Token.Scopes)
		assert.Nil(t, unknown.GrantedScopes)

		narrowed := refresh(t, test, unknown, ScopeOpenID, WithScopes(ScopeOpenID))
		assert.Nil(t, narrowed.GrantedScopes)

		narrowed = refresh(t, test, narrowed, ScopeOpenID, WithResources(testResourceA))
		assert.Nil(t, narrowed.GrantedScopes)

		plain := refresh(t, test, narrowed, "openid profile")
		assert.Equal(t, []string{ScopeOpenID, "profile"}, plain.GrantedScopes)

		later := refresh(t, test, plain, ScopeOpenID)
		assert.Equal(t, []string{ScopeOpenID, "profile"}, later.GrantedScopes)
	})

	t.Run("ShouldNotSetTheGrantWithStoredResources", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)
		result.Resources = []string{testResourceA}

		assert.Nil(t, refresh(t, test, result, ScopeOpenID).GrantedScopes)
	})

	t.Run("ShouldKeepAnEmptyGrant", func(t *testing.T) {
		test := newRefreshTest(t, nil)

		empty := refresh(t, test, test.client.ResultFromRefreshToken(testRefresh), "")
		assert.Equal(t, []string{}, empty.GrantedScopes)

		later := refresh(t, test, empty, nil)
		assert.Equal(t, []string{}, later.Token.Scopes)
		assert.Equal(t, []string{}, later.GrantedScopes)
	})
}

func TestRefreshStoredResult(t *testing.T) {
	test := newRefreshTest(t, nil)
	result := test.signIn(t, nil, WithResources(testResourceA))

	var stored Result

	require.NoError(t, json.Unmarshal([]byte(snapshot(t, result)), &stored))

	config := test.provider.config()
	config.Keys = testPublicKeys(test.keys)

	client, err := NewClient(config)
	require.NoError(t, err)

	test.respond(http.StatusOK, test.refreshed(t, &stored, nil))

	refreshed, err := client.Refresh(t.Context(), &stored)
	require.NoError(t, err)

	assert.Equal(t, testNewRefresh, refreshed.Token.RefreshToken)
	assert.Equal(t, result.Nonce, refreshed.Nonce)
	assert.Equal(t, result.AuthTime, refreshed.AuthTime)
	assert.Equal(t, testRefresh, test.token.requests[0].form.Get(paramRefreshToken))
}

func TestRefreshShouldUpdateTheDeadlines(t *testing.T) {
	old, updated := testNow.Add(time.Hour), testNow.Add(time.Minute)

	testCases := []struct {
		name                   string
		members                map[string]any
		refresh, authorization time.Time
	}{
		{"ShouldUseThoseOfTheResponse", map[string]any{paramRefreshTokenTimeout: 60, paramAuthorizationExpiresIn: 60}, updated, updated},
		{"ShouldForgetThoseOfAReplacedToken", nil, time.Time{}, time.Time{}},
		{"ShouldForgetOneOfAReplacedToken", map[string]any{paramRefreshTokenTimeout: 60}, updated, time.Time{}},
		{"ShouldKeepThoseOfAKeptToken", map[string]any{paramRefreshToken: nil}, old, old},
		{"ShouldKeepOneOfAKeptToken", map[string]any{paramRefreshToken: nil, paramAuthorizationExpiresIn: 60}, old, updated},
		{"ShouldKeepThoseOfAKeptTokenWhenTheResponseHasNoTime", map[string]any{paramRefreshToken: nil, paramRefreshTokenTimeout: "soon"}, old, old},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, nil)
			result := test.signIn(t, nil)
			result.Token.RefreshTokenExpiry, result.Token.AuthorizationExpiry = old, old

			test.respond(http.StatusOK, test.refreshed(t, result, tc.members))

			refreshed, err := test.client.Refresh(t.Context(), result)
			require.NoError(t, err)

			assert.Equal(t, tc.refresh, refreshed.Token.RefreshTokenExpiry)
			assert.Equal(t, tc.authorization, refreshed.Token.AuthorizationExpiry)

			stored, err := json.Marshal(refreshed)
			require.NoError(t, err)

			loaded := &Result{}

			require.NoError(t, json.Unmarshal(stored, loaded))
			assert.Equal(t, refreshed.Token, loaded.Token)
		})
	}
}

func TestRefreshWithParameter(t *testing.T) {
	t.Run("ShouldSendTheParametersOnce", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh, WithResultScopes("api"))
		members := map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer, paramScope: "api"}

		test.respond(http.StatusOK, members)

		refreshed, err := test.client.Refresh(t.Context(), result, WithParameter(paramAudience, "a"),
			WithParameter(paramAudience, "b"), WithParameter(paramACRValues, ""))
		require.NoError(t, err)
		assert.Nil(t, refreshed.GrantedScopes, "the parameters may have narrowed the scope")

		test.respond(http.StatusOK, members)

		refreshed, err = test.client.Refresh(t.Context(), refreshed)
		require.NoError(t, err)
		assert.Equal(t, []string{"api"}, refreshed.GrantedScopes)

		plain := url.Values{paramGrantType: {grantTypeRefreshToken}, paramRefreshToken: {testRefresh}}

		require.Len(t, test.token.requests, 2)
		assert.Equal(t, plain, test.token.requests[1].form)

		plain.Set(paramAudience, "b")
		assert.Equal(t, plain, test.token.requests[0].form)
	})

	t.Run("ShouldRefuseTheName", func(t *testing.T) {
		for _, name := range append([]string{""}, refusedGrantParameters...) {
			for _, value := range []string{"secret-value", ""} {
				test := newRefreshTest(t, nil)

				_, err := test.client.Refresh(t.Context(), test.client.ResultFromRefreshToken(testRefresh), WithParameter(name, value))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.Contains(t, err.Error(), name)
				assert.NotContains(t, err.Error(), "secret-value")
				assert.Empty(t, test.token.requests, "the refresh token is not spent")
			}
		}
	})
}

func TestResultFromRefreshToken(t *testing.T) {
	t.Run("ShouldUseTheConfiguredScopes", func(t *testing.T) {
		test := newRefreshTest(t, func(c *Config) { c.Scopes = []string{"openid profile"} })

		assert.Equal(t, &Result{
			Version:  1,
			Issuer:   test.provider.URL,
			ClientID: "client",
			Token:    Token{RefreshToken: testRefresh},
			Scopes:   []string{ScopeOpenID, "profile"},
		}, test.client.ResultFromRefreshToken(testRefresh))
	})

	t.Run("ShouldCopyTheGivenScopes", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		scopes := []string{ScopeOpenID, "email"}

		result := test.client.ResultFromRefreshToken(testRefresh, WithResultScopes(scopes...))
		scopes[0] = "changed"

		assert.Equal(t, []string{ScopeOpenID, "email"}, result.Scopes)
		assert.Nil(t, result.Token.Scopes)
	})

	t.Run("ShouldIgnoreEmptyOptions", func(t *testing.T) {
		test := newRefreshTest(t, nil)

		assert.Equal(t, test.client.ResultFromRefreshToken(testRefresh), test.client.ResultFromRefreshToken(testRefresh, WithResultScopes(), WithResultDPoPThumbprint("")))
	})

	t.Run("ShouldBindTheTokenToTheKey", func(t *testing.T) {
		key := newTestDPoPKey(t, newTestKeys(t).ecdsa, algES256)
		test := newDPoPFlow(t, func(c *Config) { c.DPoP = StaticDPoPKey(key) }, dpopTokens(nil))

		result := test.client.ResultFromRefreshToken(testRefresh, WithResultDPoPThumbprint(key.Thumbprint()))
		assert.Equal(t, test.boundResult(key), result)

		_, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		requireProof(t, test.token.requests[0], key, test.provider.URL+"/token")
	})

	t.Run("ShouldRefreshAndTakeTheAuthTime", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)

		idToken := test.idToken(t, result, map[string]any{ClaimSubject: "jane", claimNonce: "another", ClaimAuthTime: testNow.Unix() - 999})
		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: idToken}))

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)

		authTime := testNow.Unix() - 999

		require.NotNil(t, refreshed.IDToken)
		assert.Equal(t, "jane", refreshed.IDToken.Claims.Subject())
		assert.Equal(t, &authTime, refreshed.AuthTime)
		assert.Empty(t, refreshed.Nonce)
		assert.Nil(t, refreshed.Token.Scopes)
		assert.Nil(t, result.IDToken)
		assert.Nil(t, result.AuthTime)

		test.respond(http.StatusOK, test.refreshed(t, refreshed, map[string]any{paramIDToken: test.idToken(t, refreshed, map[string]any{ClaimSubject: "john"})}))

		_, err = test.client.Refresh(t.Context(), refreshed)
		require.ErrorIs(t, err, ErrClaimInvalid)
	})

	t.Run("ShouldRefuseAnIDTokenForAnotherClient", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)

		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: test.idToken(t, result, map[string]any{claimAudience: "other"})}))

		_, err := test.client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, ErrClaimInvalid)
	})
}

func TestResultFromRefreshTokenWithARequiredACR(t *testing.T) {
	testCases := []struct {
		name    string
		changes map[string]any
		err     error
	}{
		{name: "ShouldAcceptARequiredACR", changes: map[string]any{ClaimACR: "silver"}},
		{name: "ShouldRefuseAnotherACR", changes: map[string]any{ClaimACR: "tin"}, err: ErrClaimInvalid},
		{name: "ShouldRefuseAMissingACR", err: ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, nil)
			result := test.client.ResultFromRefreshToken(testRefresh, WithResultRequiredACR("gold silver"))
			test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: test.idToken(t, result, tc.changes)}))

			refreshed, err := test.client.Refresh(t.Context(), result)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrACRUnmet)
				assert.Nil(t, refreshed)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "silver", refreshed.ACR)
			assert.Equal(t, []string{"gold", "silver"}, refreshed.RequiredACR)

			test.respond(http.StatusOK, test.refreshed(t, refreshed, map[string]any{paramIDToken: test.idToken(t, refreshed, map[string]any{ClaimACR: "tin"})}))

			_, err = test.client.Refresh(t.Context(), refreshed)
			require.ErrorIs(t, err, ErrACRUnmet)
			require.ErrorIs(t, err, ErrAuthenticationChanged)
		})
	}

	t.Run("ShouldRefuseAResponseWithoutAnIDToken", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh, WithResultRequiredACR("gold"))
		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: nil}))

		_, err := test.client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, ErrIDTokenMissing)
		require.ErrorIs(t, err, ErrACRUnmet)
		require.ErrorIs(t, err, ErrAuthenticationUnmet)
	})

	t.Run("ShouldRequireTheOpenIDScopeBeforeSending", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh, WithResultScopes("api"), WithResultRequiredACR("gold"))

		_, err := test.client.Refresh(t.Context(), result)
		require.ErrorIs(t, err, ErrResultInvalid)
		assert.Empty(t, test.token.requests)
	})

	t.Run("ShouldChangeNothingWithoutAValue", func(t *testing.T) {
		client := newRefreshTest(t, nil).client

		assert.Equal(t, client.ResultFromRefreshToken(testRefresh), client.ResultFromRefreshToken(testRefresh, WithResultRequiredACR("")))
	})
}

type refreshTest struct {
	callbackTest
}

func newRefreshTest(t *testing.T, configure func(*Config)) refreshTest {
	t.Helper()

	return refreshTest{callbackTest: newCallbackTest(t, configure)}
}

func (r refreshTest) signIn(t *testing.T, changes map[string]any, opts ...AuthorizeOption) *Result {
	t.Helper()

	claims := map[string]any{ClaimAuthTime: testNow.Unix() - 30, ClaimAMR: []string{"pwd"}, "address": map[string]any{"country": "NZ"}}

	maps.Copy(claims, changes)

	state := r.authorize(t, opts...)
	r.respond(http.StatusOK, r.tokens(t, state, claims))

	result, err := r.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))
	require.NoError(t, err)

	r.token.mu.Lock()
	r.token.requests = nil
	r.token.mu.Unlock()

	return result
}

func (r refreshTest) idToken(t *testing.T, result *Result, changes map[string]any) string {
	t.Helper()

	claims := testClaims(map[string]any{claimIssuer: r.provider.URL, claimNonce: nil, ClaimAuthTime: testNow.Unix() - 30, claimIssuedAt: testNow.Unix() - 1})

	if result.Nonce != "" {
		claims[claimNonce] = result.Nonce
	}

	for name, value := range changes {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}

	return signIDToken(t, r.keys.rsa, algRS256, claims)
}

func (r refreshTest) refreshed(t *testing.T, result *Result, changes map[string]any) map[string]any {
	t.Helper()

	members := map[string]any{
		paramAccessToken:  testNewAccessToken,
		paramTokenType:    tokenTypeBearer,
		paramRefreshToken: testNewRefresh,
		paramExpiresIn:    60,
		paramIDToken:      r.idToken(t, result, nil),
	}

	for name, value := range changes {
		if value == nil {
			delete(members, name)
		} else {
			members[name] = value
		}
	}

	return members
}

func snapshot(t *testing.T, result *Result) string {
	t.Helper()

	data, err := json.Marshal(result)
	require.NoError(t, err)

	return string(data)
}

func scramble(result *Result) {
	for _, values := range [][]string{result.Scopes, result.GrantedScopes, result.Resources, result.Token.Scopes, result.AMR, result.RequiredACR} {
		for i := range values {
			values[i] = "changed"
		}
	}

	if result.AuthTime != nil {
		*result.AuthTime = 1
	}

	if result.IDToken != nil {
		if amr, ok := result.IDToken.Claims[ClaimAMR].([]any); ok {
			amr[0] = "changed"
		}

		if address, ok := result.IDToken.Claims["address"].(map[string]any); ok {
			address["country"] = "changed"
		}

		if groups, ok := result.IDToken.Claims["groups"].([]string); ok {
			groups[0] = "changed"
		}

		result.IDToken.Claims[ClaimSubject] = "changed"
		result.IDToken.Raw = "changed"
	}
}
