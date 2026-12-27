// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateShouldRefuseALostRequirement(t *testing.T) {
	testCases := []struct {
		name string

		opt    AuthorizeOption
		change func(*State)
	}{
		{"ShouldRefuseALostRequiredACR", WithRequiredACR("gold"), func(s *State) { s.RequiredACR = nil }},
		{"ShouldRefuseALostMaxAge", WithMaxAge(time.Minute), func(s *State) { s.MaxAge = nil }},
		{"ShouldRefuseALostLoginRequest", WithPrompt(PromptLogin), func(s *State) { s.LoginRequested = false }},
		{"ShouldRefuseAGainedRequiredACR", WithMaxAge(time.Minute), func(s *State) { s.RequiredACR = []string{"gold"} }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, nil)
			state := reload(t, test.authorize(t, tc.opt))

			require.NoError(t, test.client.checkState(state))

			tc.change(&state)

			_, err := test.client.Callback(t.Context(), reload(t, state), ResponseModeQuery, callbackValues(state))
			require.ErrorIs(t, err, ErrStateInvalid)
			assert.ErrorContains(t, err, reasonVersion)
		})
	}
}

func TestClaimsParameterShouldBeEnforced(t *testing.T) {
	const (
		essentialACR      = `{"id_token":{"acr":{"essential":true,"values":["gold","silver"]}}}`
		essentialAuthTime = `{"id_token":{"auth_time":{"essential":true}}}`
		requestedSubject  = `{"id_token":{"sub":{"value":"john"}}}`
	)

	testCases := []struct {
		name   string
		value  string
		claims map[string]any
		claim  string
	}{
		{name: "ShouldAcceptARequiredACR", value: essentialACR, claims: map[string]any{ClaimACR: "silver"}},
		{name: "ShouldRefuseAnotherACR", value: essentialACR, claims: map[string]any{ClaimACR: "tin"}, claim: ClaimACR},
		{name: "ShouldRefuseAMissingACR", value: essentialACR, claim: ClaimACR},
		{name: "ShouldReadASingleACR", value: `{"id_token":{"acr":{"essential":true,"value":"gold"}}}`, claims: map[string]any{ClaimACR: "tin"}, claim: ClaimACR},
		{name: "ShouldAcceptAnotherVoluntaryACR", value: `{"id_token":{"acr":{"values":["gold"]}}}`, claims: map[string]any{ClaimACR: "tin"}},
		{name: "ShouldAcceptAMissingEssentialACRWithoutAValue", value: `{"id_token":{"acr":{"essential":true}}}`},
		{name: "ShouldAcceptAnEssentialAuthTime", value: essentialAuthTime, claims: map[string]any{ClaimAuthTime: 1}},
		{name: "ShouldRefuseAMissingEssentialAuthTime", value: essentialAuthTime, claim: ClaimAuthTime},
		{name: "ShouldAcceptAMissingVoluntaryAuthTime", value: `{"id_token":{"auth_time":null}}`},
		{name: "ShouldAcceptTheRequestedSubject", value: requestedSubject},
		{name: "ShouldRefuseAnotherSubject", value: requestedSubject, claims: map[string]any{ClaimSubject: "jane"}, claim: ClaimSubject},
		{name: "ShouldIgnoreWhatItDoesNotKnow", value: `{"id_token":{"email":{"essential":true},"acr":{"purpose":1}},"userinfo":null,"other":[]}`},
		{name: "ShouldAcceptANullMember", value: `{"id_token":null}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, nil)
			state := reload(t, test.authorize(t, WithParameter(paramClaims, tc.value)))

			test.respond(http.StatusOK, test.tokens(t, state, tc.claims))

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			if tc.claim == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, ErrClaimInvalid)
			assert.ErrorContains(t, err, "'"+tc.claim+"' claim")
		})
	}

	t.Run("ShouldRefuseAnInvalidClaimsParameter", func(t *testing.T) {
		testCases := []struct {
			name string
			have string
		}{
			{name: "ShouldRefuseTextWhichIsNotJSON", have: "private"},
			{name: "ShouldRefuseAnArray", have: `["private"]`},
			{name: "ShouldRefuseNull", have: "null"},
			{name: "ShouldRefuseARepeatedMember", have: `{"id_token":{},"id_token":{"private":null}}`},
			{name: "ShouldRefuseAnIDTokenOfAnotherType", have: `{"id_token":"private"}`},
			{name: "ShouldRefuseAnACROfAnotherType", have: `{"id_token":{"acr":"private"}}`},
			{name: "ShouldRefuseAnACRValueOfAnotherType", have: `{"id_token":{"acr":{"essential":true,"value":["private"]}}}`},
			{name: "ShouldRefuseACRValuesOfAnotherType", have: `{"id_token":{"acr":{"essential":true,"values":"private"}}}`},
			{name: "ShouldRefuseAnEssentialOfAnotherType", have: `{"id_token":{"auth_time":{"essential":"private"}}}`},
			{name: "ShouldRefuseTwoSubjects", have: `{"id_token":{"sub":{"values":["private","other"]}}}`},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithParameter(paramClaims, tc.have))

				require.ErrorIs(t, err, ErrOptionInvalid)
				assert.ErrorContains(t, err, paramClaims)
				assert.NotContains(t, err.Error(), "private")
			})
		}
	})
}

func TestLoginPromptShouldBeRecorded(t *testing.T) {
	testCases := []struct {
		name     string
		have     []AuthorizeOption
		expected bool
	}{
		{name: "ShouldRecordLogin", have: []AuthorizeOption{WithPrompt(PromptLogin)}, expected: true},
		{name: "ShouldRecordLoginWithAnother", have: []AuthorizeOption{WithPrompt(PromptConsent, PromptLogin)}, expected: true},
		{name: "ShouldRecordTheParameter", have: []AuthorizeOption{WithParameter(paramPrompt, "vendor login")}, expected: true},
		{name: "ShouldNotRecordAnotherPrompt", have: []AuthorizeOption{WithPrompt(PromptConsent, PromptSelectAccount)}},
		{name: "ShouldNotRecordAPartOfAValue", have: []AuthorizeOption{WithParameter(paramPrompt, "vendor_login")}},
		{name: "ShouldNotRecordNoPrompt"},
		{name: "ShouldNotRecordItWithoutOpenID", have: []AuthorizeOption{WithPrompt(PromptLogin), WithScopes("profile")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request, _ := newAuthorizeTest(t, nil, nil).authorize(t, tc.have...)

			assert.Equal(t, tc.expected, request.State.LoginRequested)
		})
	}
}

func TestLoginPromptShouldBeChecked(t *testing.T) {
	now := testNow.Unix()
	ignored := func(c *Config) { c.AllowIgnoredLoginPrompt = true }
	invalid := func(c *Config) { c.AllowInvalidAuthTime = true }

	testCases := []struct {
		name      string
		configure func(*Config)
		opts      []AuthorizeOption
		have      any
		expected  *int64
		err       error
	}{
		{name: "ShouldAcceptANewLogin", opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: now, expected: new(now)},
		{name: "ShouldAcceptTheLeeway", opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: now - 60, expected: new(now - 60)},
		{name: "ShouldRefuseAnOldLogin", opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldRefuseAnOldLoginOfTheParameter", opts: []AuthorizeOption{WithParameter(paramPrompt, "login")}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldRefuseAnOldLoginWithinTheMaxAge", opts: []AuthorizeOption{WithPrompt(PromptLogin), WithMaxAge(time.Hour)}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldRefuseAnOldLoginOfTheImplicitFlow", opts: []AuthorizeOption{WithPrompt(PromptLogin), WithImplicitFlow(ImplicitIDToken)}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldAcceptAnUnknownTime", opts: []AuthorizeOption{WithPrompt(PromptLogin)}},
		{name: "ShouldAcceptAnOldLoginWithAnotherPrompt", opts: []AuthorizeOption{WithPrompt(PromptSelectAccount)}, have: now - 3600, expected: new(now - 3600)},
		{name: "ShouldAcceptAnOldLoginWithoutAPrompt", have: now - 3600, expected: new(now - 3600)},
		{name: "ShouldAllowAnIgnoredPrompt", configure: ignored, opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: now - 3600, expected: new(now - 3600)},
		{name: "ShouldNotAllowAnIgnoredMaxAge", configure: ignored, opts: []AuthorizeOption{WithPrompt(PromptLogin), WithMaxAge(0)}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldNotAllowAnInvalidTimeWithAnIgnoredPrompt", configure: ignored, opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: "yesterday", err: ErrClaimInvalid},
		{name: "ShouldNotAllowAnIgnoredPromptWithAnInvalidTime", configure: invalid, opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: now - 61, err: ErrAuthenticationTooOld},
		{name: "ShouldNotHaveATimeWhichCannotBeRead", configure: invalid, opts: []AuthorizeOption{WithPrompt(PromptLogin)}, have: "yesterday"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, tc.configure)
			state := reload(t, test.authorize(t, tc.opts...))
			changes := map[string]any{ClaimAuthTime: tc.have}
			mode, parameters := ResponseModeQuery, callbackValues(state)

			if state.ResponseType != "" {
				changes[claimAccessTokenHash] = nil
				mode = state.ResponseMode
				parameters = url.Values{paramState: {state.State}, paramIDToken: {signIDToken(t, test.keys.rsa, algRS256, test.claims(state, changes))}}
			} else {
				test.respond(http.StatusOK, test.tokens(t, state, changes))
			}

			result, err := test.client.Callback(t.Context(), state, mode, parameters)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.Equal(t, tc.err == ErrAuthenticationTooOld, errors.Is(err, ErrAuthenticationUnmet))
				assert.Nil(t, result)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, result.AuthTime)
		})
	}
}

func TestMaxAgeParameterWithoutOpenID(t *testing.T) {
	request, query := newAuthorizeTest(t, nil, func(c *Config) { c.Scopes = []string{"purchase"} }).authorize(t, WithParameter(paramMaxAge, "05"))

	assert.Equal(t, []string{"5"}, query[paramMaxAge])
	assert.Nil(t, request.State.MaxAge)
	assert.Equal(t, 1, request.State.Version)
}

func TestWithRequiredACR(t *testing.T) {
	const essential = `{"essential":true,"values":["gold","silver"]}`

	supported := func(_ *testProvider, m map[string]any) { m[metadataClaimsParameterSupported] = true }

	testCases := []struct {
		name      string
		document  func(*testProvider, map[string]any)
		opts      []AuthorizeOption
		acrValues []string
		claims    string
	}{
		{name: "ShouldSendACRValues", acrValues: []string{"gold silver"}},
		{name: "ShouldSendACRValuesWhenTheMemberIsMalformed", document: func(_ *testProvider, m map[string]any) { m[metadataClaimsParameterSupported] = "yes" }, acrValues: []string{"gold silver"}},
		{name: "ShouldSendAnEssentialClaim", document: supported, claims: `{"id_token":{"acr":` + essential + `}}`},
		{
			name:     "ShouldKeepTheOtherClaims",
			document: supported,
			opts:     []AuthorizeOption{WithParameter(paramClaims, `{"userinfo":{"email":null},"id_token":{"n":{"value":12345678901234567890}}}`)},
			claims:   `{"id_token":{"acr":` + essential + `,"n":{"value":12345678901234567890}},"userinfo":{"email":null}}`,
		},
		{name: "ShouldReplaceANullMember", document: supported, opts: []AuthorizeOption{WithParameter(paramClaims, `{"id_token":null}`)}, claims: `{"id_token":{"acr":` + essential + `}}`},
		{name: "ShouldSendOnlyTheGivenACRValues", document: supported, opts: []AuthorizeOption{WithACRValues("bronze")}, acrValues: []string{"bronze"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			request, query := newAuthorizeTest(t, tc.document, nil).authorize(t, append(tc.opts, WithRequiredACR("gold", "silver"))...)

			assert.Equal(t, tc.acrValues, query[paramACRValues])
			assert.Equal(t, tc.claims, query.Get(paramClaims))
			assert.Equal(t, []string{"gold", "silver"}, request.State.RequiredACR)
		})
	}

	t.Run("ShouldRefuseAConflictingRequest", func(t *testing.T) {
		testCases := []struct {
			name string
			opts []AuthorizeOption
		}{
			{name: "ShouldRefuseAnACRInBoth", opts: []AuthorizeOption{WithRequiredACR("gold"), WithParameter(paramClaims, `{"id_token":{"acr":{"value":"gold"}}}`)}},
			{name: "ShouldRefuseACRValuesInBoth", opts: []AuthorizeOption{WithACRValues("gold"), WithParameter(paramClaims, `{"id_token":{"acr":{"value":"gold"}}}`)}},
			{name: "ShouldRefuseTextWhichIsNotUTF8", opts: []AuthorizeOption{WithRequiredACR("\xff")}},
			{name: "ShouldRefuseClaimsWithoutOpenID", opts: []AuthorizeOption{WithScopes("profile"), WithParameter(paramClaims, `{"id_token":{"sub":{"value":"john"}}}`)}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := newAuthorizeTest(t, supported, nil).client.Authorize(t.Context(), testRedirectURI, tc.opts...)

				require.ErrorIs(t, err, ErrOptionInvalid)
			})
		}
	})
}

func TestClaimsAMR(t *testing.T) {
	testCases := []struct {
		name     string
		claims   Claims
		expected []string
	}{
		{name: "ShouldReturnAnArrayOfStrings", claims: Claims{ClaimAMR: []any{"pwd", "otp"}}, expected: []string{"pwd", "otp"}},
		{name: "ShouldReturnStrings", claims: Claims{ClaimAMR: []string{"pwd"}}, expected: []string{"pwd"}},
		{name: "ShouldReturnAnEmptyArray", claims: Claims{ClaimAMR: []any{}}, expected: []string{}},
		{name: "ShouldReturnNothingForAnotherItem", claims: Claims{ClaimAMR: []any{"pwd", 5.0, "otp"}}},
		{name: "ShouldReturnNothingForANullItem", claims: Claims{ClaimAMR: []any{"pwd", nil}}},
		{name: "ShouldReturnNothingForAString", claims: Claims{ClaimAMR: "pwd"}},
		{name: "ShouldReturnNothingForAnObject", claims: Claims{ClaimAMR: map[string]any{"pwd": true}}},
		{name: "ShouldReturnNothingWithoutTheClaim", claims: Claims{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, tc.claims.AMR())
		})
	}
}

func TestResultShouldNotHaveAPartialAMR(t *testing.T) {
	result := newRefreshTest(t, nil).signIn(t, map[string]any{ClaimAMR: []any{"pwd", 5, "otp"}})

	assert.Nil(t, result.AMR)
	assert.Equal(t, []string{"pwd", "otp"}, result.IDToken.Claims.Strings(ClaimAMR))
}

func TestMetadataShouldNotShareTheClaimsParameterSupport(t *testing.T) {
	metadata := Metadata{ClaimsParameterSupported: new(true)}
	*metadata.clone().ClaimsParameterSupported = false

	assert.True(t, *metadata.ClaimsParameterSupported)
}

func TestAuthenticationErrors(t *testing.T) {
	testCases := []struct {
		name   string
		claims map[string]any
		is     []error
		not    []error
	}{
		{name: "ShouldSayThatTheACRIsUnmet", claims: map[string]any{ClaimACR: "tin", ClaimAuthTime: testNow.Unix()}, is: []error{ErrACRUnmet, ErrAuthenticationUnmet}, not: []error{ErrAuthenticationTooOld}},
		{name: "ShouldSayThatItIsTooOld", claims: map[string]any{ClaimACR: "gold", ClaimAuthTime: 1}, is: []error{ErrAuthenticationTooOld, ErrAuthenticationUnmet}, not: []error{ErrACRUnmet}},
		{name: "ShouldNotExcuseAMissingAuthTime", claims: map[string]any{ClaimACR: "gold"}, not: []error{ErrAuthenticationTooOld, ErrAuthenticationUnmet}},
		{name: "ShouldNotExcuseAnAuthTimeInTheFuture", claims: map[string]any{ClaimACR: "gold", ClaimAuthTime: testNow.Unix() + 3600}, not: []error{ErrAuthenticationTooOld, ErrAuthenticationUnmet}},
		{name: "ShouldNotExcuseAnotherClaim", claims: map[string]any{claimNonce: "other"}, not: []error{ErrACRUnmet, ErrAuthenticationUnmet}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newCallbackTest(t, nil)
			state := test.authorize(t, WithRequiredACR("gold"), WithMaxAge(time.Minute))
			test.respond(http.StatusOK, test.tokens(t, state, tc.claims))

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, callbackValues(state))

			for _, target := range append(tc.is, ErrClaimInvalid) {
				require.ErrorIs(t, err, target)
			}

			for _, target := range tc.not {
				require.NotErrorIs(t, err, target)
			}
		})
	}

	t.Run("ShouldJudgeTheCodeOfAServerError", func(t *testing.T) {
		testCases := []struct {
			name  string
			unmet bool
		}{{name: errorUnmetAuthenticationRequirements, unmet: true}, {name: errorAccessDenied, unmet: false}}

		for _, tc := range testCases {
			t.Run("ShouldReadTheErrorOfTheServer_"+tc.name, func(t *testing.T) {
				test := newCallbackTest(t, nil)
				state := test.authorize(t)

				_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, url.Values{paramState: {state.State}, paramError: {tc.name}})

				assert.Equal(t, tc.unmet, errors.Is(err, ErrAuthenticationUnmet))
				assert.NotErrorIs(t, err, ErrClaimInvalid)
			})
		}
	})
}

func TestRefreshShouldKeepTheAuthentication(t *testing.T) {
	methods := []string{"pwd", "otp"}

	testCases := []struct {
		name   string
		opts   []AuthorizeOption
		claims map[string]any
		unmet  bool
	}{
		{name: "ShouldKeepWhatIsAbsent", opts: []AuthorizeOption{WithRequiredACR("gold", "silver")}},
		{name: "ShouldTreatNullAsAbsent", opts: []AuthorizeOption{WithRequiredACR("gold", "silver")}, claims: map[string]any{ClaimACR: json.RawMessage("null")}},
		{name: "ShouldKeepTheOriginalOfAnotherAcceptedACR", opts: []AuthorizeOption{WithRequiredACR("gold", "silver")}, claims: map[string]any{ClaimACR: "silver", ClaimAMR: []string{"pwd"}}},
		{name: "ShouldKeepTheOriginalWithoutARequirement", claims: map[string]any{ClaimACR: "tin", ClaimAMR: []string{"pwd"}}},
		{name: "ShouldRefuseAnACRWhichBreaksTheRequirement", opts: []AuthorizeOption{WithRequiredACR("gold", "silver")}, claims: map[string]any{ClaimACR: "tin"}, unmet: true},
		{name: "ShouldRefuseAnACRWhichIsNotAString", opts: []AuthorizeOption{WithRequiredACR("gold", "silver")}, claims: map[string]any{ClaimACR: 1}, unmet: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, nil)
			result := test.signIn(t, map[string]any{ClaimACR: "gold", ClaimAMR: methods}, tc.opts...)

			require.Equal(t, "gold", result.ACR)
			require.Equal(t, methods, result.AMR)

			test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: test.idToken(t, result, tc.claims)}))

			refreshed, err := test.client.Refresh(t.Context(), result)

			if tc.unmet {
				require.ErrorIs(t, err, ErrACRUnmet)
				assert.Nil(t, refreshed)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, "gold", refreshed.ACR)
			assert.Equal(t, methods, refreshed.AMR)
			assert.Equal(t, result.RequiredACR, refreshed.RequiredACR)
			assert.Equal(t, result.Version, refreshed.Version)
		})
	}

	t.Run("ShouldTakeTheFirstWhenThereWasNoIDToken", func(t *testing.T) {
		test := newRefreshTest(t, nil)
		result := test.client.ResultFromRefreshToken(testRefresh)
		test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: test.idToken(t, result, map[string]any{ClaimACR: "gold", ClaimAMR: methods})}))

		refreshed, err := test.client.Refresh(t.Context(), result)
		require.NoError(t, err)
		assert.Equal(t, "gold", refreshed.ACR)
		assert.Equal(t, methods, refreshed.AMR)
	})

	t.Run("ShouldRefuseAnUnmetRequirement", func(t *testing.T) {
		testCases := []struct {
			name   string
			change func(*Result)
		}{
			{name: "ShouldRefuseALostRequirement", change: func(r *Result) { r.RequiredACR = nil }},
			{name: "ShouldRefuseAnACRWithoutAnIDToken", change: func(r *Result) {
				r.IDToken, r.Nonce, r.AuthTime, r.AMR, r.RequiredACR, r.Version = nil, "", nil, nil, nil, 1
			}},
			{name: "ShouldRefuseAnAMRWithoutAnIDToken", change: func(r *Result) {
				r.IDToken, r.Nonce, r.AuthTime, r.ACR, r.RequiredACR, r.Version = nil, "", nil, "", nil, 1
			}},
			{name: "ShouldRefuseARequiredACRWithoutTheOpenIDScope", change: func(r *Result) {
				r.IDToken, r.Nonce, r.AuthTime, r.ACR, r.AMR, r.Scopes = nil, "", nil, "", nil, []string{"api"}
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newRefreshTest(t, nil)
				result := test.signIn(t, map[string]any{ClaimACR: "gold"}, WithRequiredACR("gold"))
				tc.change(result)

				_, err := test.client.Refresh(t.Context(), result)
				require.ErrorIs(t, err, ErrResultInvalid)
				assert.Empty(t, test.token.requests)
			})
		}
	})
}

func TestDeviceAuthorizeRequirements(t *testing.T) {
	const everything = `{"id_token":{"auth_time":{"essential":true},"sub":{"value":"john"}}}`

	respond := serveJSON(http.StatusOK, deviceMembers(nil))
	openID := func(c *Config) { c.Scopes = []string{ScopeOpenID} }

	t.Run("ShouldSendAndRecordThem", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, openID, respond)

		device, err := test.client.DeviceAuthorize(t.Context(), WithRequiredACR("gold", "silver"), WithMaxAge(time.Minute), WithParameter(paramClaims, everything))
		require.NoError(t, err)

		assert.Equal(t, url.Values{paramScope: {ScopeOpenID}, paramACRValues: {"gold silver"}, paramMaxAge: {"60"}, paramClaims: {everything}}, test.device.requests[0].form)
		assert.Equal(t, []string{"gold", "silver"}, device.RequiredACR)
		assert.Equal(t, new(int64(60)), device.MaxAge)
		assert.True(t, device.AuthTimeRequired)
		assert.Equal(t, "john", device.RequiredSubject)
		assert.Equal(t, 31, device.Version)
	})

	t.Run("ShouldRecordTheMaxAgeParameter", func(t *testing.T) {
		device, err := newDeviceAuthorizeTest(t, openID, respond).client.DeviceAuthorize(t.Context(), WithParameter(paramMaxAge, "60"), WithACRValues("gold"))
		require.NoError(t, err)

		assert.Equal(t, new(int64(60)), device.MaxAge)
		assert.Empty(t, device.RequiredACR)
	})

	t.Run("ShouldRecordTheLoginPrompt", func(t *testing.T) {
		device, err := newDeviceAuthorizeTest(t, openID, respond).client.DeviceAuthorize(t.Context(), WithParameter(paramPrompt, "login"))
		require.NoError(t, err)

		assert.True(t, device.LoginRequested)
		assert.Equal(t, 33, device.Version)
	})

	t.Run("ShouldOnlySendTheMaxAgeParameterWithoutOpenID", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, nil, respond)

		device, err := test.client.DeviceAuthorize(t.Context(), WithParameter(paramMaxAge, "60"))
		require.NoError(t, err)

		assert.Equal(t, "60", test.device.requests[0].form.Get(paramMaxAge))
		assert.Nil(t, device.MaxAge)
	})

	testCases := []struct {
		name string
		opt  DeviceAuthorizeOption
	}{
		{name: "ShouldRefuseARequiredACRWithoutOpenID", opt: WithRequiredACR("gold")},
		{name: "ShouldRefuseAMaxAgeWithoutOpenID", opt: WithMaxAge(time.Minute)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newDeviceAuthorizeTest(t, nil, respond)

			_, err := test.client.DeviceAuthorize(t.Context(), tc.opt)
			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Empty(t, test.device.requests)
		})
	}
}

func TestDeviceWaitShouldCheckTheRequirements(t *testing.T) {
	keys := newTestKeys(t)
	configure := func(c *Config) { c.Keys = testPublicKeys(keys) }

	testCases := []struct {
		name   string
		claims map[string]any
		err    error
	}{
		{name: "ShouldAcceptWhatIsRequired", claims: map[string]any{ClaimACR: "gold", ClaimAuthTime: testNow.Unix() - 60}},
		{name: "ShouldRefuseAnotherACR", claims: map[string]any{ClaimACR: "tin", ClaimAuthTime: testNow.Unix()}, err: ErrACRUnmet},
		{name: "ShouldRefuseAnOldAuthentication", claims: map[string]any{ClaimACR: "gold", ClaimAuthTime: 1}, err: ErrAuthenticationTooOld},
		{name: "ShouldRefuseAMissingAuthTime", claims: map[string]any{ClaimACR: "gold"}, err: ErrClaimInvalid},
		{name: "ShouldRefuseAnotherSubject", claims: map[string]any{ClaimSubject: "jane", ClaimACR: "gold", ClaimAuthTime: testNow.Unix()}, err: ErrClaimInvalid},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				claims := testClaims(map[string]any{claimIssuer: "https://issuer.example", claimNonce: nil})
				maps.Copy(claims, tc.claims)

				test := newDeviceTest(t, configure, replyJSON(http.StatusOK, map[string]any{
					paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: signIDToken(t, keys.rsa, algRS256, claims),
				}))

				device := test.device()
				device.Scopes, device.RequiredACR, device.MaxAge, device.RequiredSubject = []string{ScopeOpenID}, []string{"gold"}, new(int64(60)), "john"
				device.Version = device.formatVersion()

				result, err := test.client.DeviceWait(t.Context(), device)

				if tc.err != nil {
					require.ErrorIs(t, err, tc.err)
					assert.Nil(t, result)
					assert.Len(t, test.requests, 1)

					return
				}

				require.NoError(t, err)
				assert.Equal(t, "gold", result.ACR)
				assert.Equal(t, []string{"gold"}, result.RequiredACR)
				assert.Equal(t, 3, result.Version)
			})
		})
	}

	t.Run("ShouldRefuseAnIgnoredLoginPrompt", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, configure, replyJSON(http.StatusOK, map[string]any{
				paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer,
				paramIDToken: signIDToken(t, keys.rsa, algRS256, testClaims(map[string]any{claimIssuer: "https://issuer.example", claimNonce: nil, ClaimAuthTime: 1})),
			}))

			device := test.device()
			device.Scopes, device.LoginRequested = []string{ScopeOpenID}, true
			device.Version = device.formatVersion()

			_, err := test.client.DeviceWait(t.Context(), device)
			require.ErrorIs(t, err, ErrAuthenticationTooOld)
		})
	})

	t.Run("ShouldRefuseAnUnmetRequirement", func(t *testing.T) {
		testCases := []struct {
			name   string
			change func(*DeviceAuthorization)
		}{
			{name: "ShouldRefuseALostRequirement", change: func(d *DeviceAuthorization) { d.RequiredACR = nil }},
			{name: "ShouldRefuseALostScope", change: func(d *DeviceAuthorization) { d.Scopes = nil }},
			{name: "ShouldRefuseAMaxAgeWhichIsOutOfRange", change: func(d *DeviceAuthorization) { d.MaxAge = new(int64(-1)) }},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDeviceTest(t, configure, replyTokens)

				device := test.device()
				device.Scopes, device.RequiredACR, device.MaxAge = []string{ScopeOpenID}, []string{"gold"}, new(int64(60))
				device.Version = device.formatVersion()
				tc.change(device)

				_, err := test.client.DeviceWait(t.Context(), device)
				require.ErrorIs(t, err, ErrDeviceInvalid)
				assert.Empty(t, test.requests)
			})
		}
	})
}
