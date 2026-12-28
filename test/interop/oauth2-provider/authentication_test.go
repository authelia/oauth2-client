// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestRequiredACR(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name     string
		enforced bool
		acr      string
		server   bool
		unmet    bool
	}{
		{name: "ShouldAcceptWhatIsRequired", acr: "gold"},
		{name: "ShouldAcceptWhatIsRequiredAsAnEssentialClaim", enforced: true, acr: "gold"},
		{name: "ShouldRefuseWhatAServerWithoutEnforcementReturns", acr: "tin", unmet: true},
		{name: "ShouldReadTheRefusalOfAServerWhichEnforcesTheClaim", enforced: true, acr: "tin", server: true, unmet: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			p.acr, p.amr = tc.acr, []string{"pwd", "otp"}
			p.config.EnforceClaimsParameter = tc.enforced
			p.metadata[metadataClaimsParameterSupported] = tc.enforced

			state, mode, parameters := authorize(t, p, client, rp.WithRequiredACR("gold", "silver"), rp.WithMaxAge(time.Minute))

			query := p.received(pathAuthorize)[0].query
			assert.Equal(t, tc.enforced, query.Has(paramClaims))
			assert.Equal(t, !tc.enforced, query.Has(paramACRValues))

			result, err := client.Callback(t.Context(), state, mode, parameters)

			if tc.unmet {
				require.ErrorIs(t, err, rp.ErrAuthenticationUnmet)

				var server *rp.ServerError

				assert.Equal(t, tc.server, errors.As(err, &server))

				return
			}

			require.NoError(t, err)

			refreshed, err := client.Refresh(t.Context(), result)
			require.NoError(t, err)

			for _, r := range []*rp.Result{result, refreshed} {
				assert.Equal(t, "gold", r.ACR)
				assert.Equal(t, []string{"pwd", "otp"}, r.AMR)
				assert.NotNil(t, r.AuthTime)
			}
		})
	}
}

func TestClaimsRequest(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name    string
		acr     string
		subject string
		opts    []rp.AuthorizeOption
		err     error
	}{
		{name: "ShouldAcceptWhatWasRequested", acr: "gold", subject: subject},
		{name: "ShouldAcceptItWhenPushed", acr: "gold", subject: subject, opts: []rp.AuthorizeOption{rp.WithPAR()}},
		{name: "ShouldReadTheRefusalOfAnACR", acr: "tin", subject: subject, err: rp.ErrAuthenticationUnmet},
		{name: "ShouldFailForAnotherSubject", acr: "gold", subject: "other", err: &rp.ServerError{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, auth, key := requestObjectSetup(t, rp.Encryption{})
			p.acr = tc.acr
			p.config.EnforceClaimsParameter = true
			p.metadata[metadataClaimsParameterSupported] = true

			client := newClient(t, p, auth, withRequestObjects(t, key))

			state, mode, parameters := authorize(t, p, client, append(tc.opts, rp.WithClaims(rp.ClaimsRequest{
				UserInfo: map[string]rp.ClaimRequest{rp.ClaimEmail: {Essential: true}, rp.ClaimPhoneNumber: {}},
				IDToken: map[string]rp.ClaimRequest{
					rp.ClaimACR: {Essential: true, Values: []any{"gold"}}, rp.ClaimAuthTime: {Essential: true}, rp.ClaimSubject: {Value: tc.subject},
				},
			}))...)

			result, err := client.Callback(t.Context(), state, mode, parameters)

			var server *rp.ServerError

			switch {
			case errors.As(tc.err, &server):
				require.ErrorAs(t, err, &server)
			case tc.err != nil:
				require.ErrorIs(t, err, tc.err)
			default:
				require.NoError(t, err)
				assert.Equal(t, "gold", result.ACR)
				assert.Equal(t, tc.subject, result.IDToken.Claims.Subject())
			}
		})
	}
}

func TestPrompt(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)

	login(t, p, client, rp.WithPrompt(rp.PromptLogin, rp.PromptConsent))
	assert.Equal(t, "login consent", p.received(pathAuthorize)[0].query.Get("prompt"))
}

func TestSignInWithAnIDTokenHint(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name string
		opts []rp.AuthorizeOption
	}{{name: "InTheURL", opts: nil}, {name: "Pushed", opts: []rp.AuthorizeOption{rp.WithPAR()}}}

	for _, tc := range testCases {
		t.Run("ShouldAcceptTheSameEndUser_"+tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			first := login(t, p, client)

			again := login(t, p, client, append(tc.opts, rp.WithIDTokenHint(first.IDToken.Raw))...)
			assert.Equal(t, first.IDToken.Claims.Subject(), again.IDToken.Claims.Subject())
		})
	}

	t.Run("ShouldReadTheRefusalOfAnotherEndUser", func(t *testing.T) {
		p, client := newBasicProvider(t)

		claims := login(t, p, client).IDToken.Claims
		claims[rp.ClaimSubject] = "other"

		hint, err := signJWT(p.key, claims)
		require.NoError(t, err)

		state, mode, parameters := authorize(t, p, client, rp.WithIDTokenHint(hint))

		_, err = client.Callback(t.Context(), state, mode, parameters)

		var server *rp.ServerError

		require.ErrorAs(t, err, &server)
		assert.Equal(t, "login_required", server.Code)
	})
}

func TestDeviceFlowRequirements(t *testing.T) {
	interop.SkipShort(t)

	testCases := []struct {
		name  string
		acr   string
		unmet bool
	}{
		{name: "ShouldAcceptWhatIsRequired", acr: "gold"},
		{name: "ShouldRefuseAnotherACR", acr: "tin", unmet: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, client := newBasicProvider(t)
			p.acr = tc.acr

			device, err := client.DeviceAuthorize(t.Context(), rp.WithRequiredACR("gold"), rp.WithMaxAge(time.Minute))
			require.NoError(t, err)

			decide(t, p, device, decisionApprove)

			result, err := client.DeviceWait(t.Context(), device)

			if tc.unmet {
				require.ErrorIs(t, err, rp.ErrACRUnmet)

				return
			}

			require.NoError(t, err)
			requireSignedIn(t, result)
			assert.Equal(t, "gold", result.ACR)
		})
	}
}

func TestStepUp(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t, func(c *rp.Config) {
		c.Scopes, c.Discovery = []string{apiScope}, rp.DiscoveryOpenID
	})
	p.acr = "gold"

	p.config.DPoPEnabled = true

	var challenge *rp.StepUpChallenge

	for _, scheme := range []string{tokenTypeBearer, tokenTypeDPoP} {
		header := http.Header{}
		header.Set(headerWWWAuthenticate, p.stepUpChallenge(t, scheme, 5, "gold", "silver"))

		var ok bool

		challenge, ok = rp.ReadStepUpChallenge(header)
		require.True(t, ok, "%s", header)
		assert.Equal(t, []string{"gold", "silver"}, challenge.ACRValues)
		assert.Equal(t, new(5*time.Second), challenge.MaxAge)
	}

	p.config.DPoPEnabled = false

	state, mode, parameters := authorize(t, p, client, rp.WithStepUp(challenge))

	assert.Equal(t, url.Values{paramACRValues: {"gold silver"}, paramMaxAge: {"5"}}, only(p.received(pathAuthorize)[0].query, paramACRValues, paramMaxAge))

	result, err := client.Callback(t.Context(), state, mode, parameters)
	require.NoError(t, err)
	assert.NotEmpty(t, result.Token.AccessToken)
	assert.Nil(t, result.IDToken)
}

func TestUserInfoStepUp(t *testing.T) {
	interop.SkipShort(t)

	p, client := newBasicProvider(t)
	result := login(t, p, client)

	p.userInfoStepUp = true

	_, err := client.UserInfo(t.Context(), result)

	var serverError *rp.ServerError

	require.ErrorAs(t, err, &serverError)
	require.ErrorIs(t, err, rp.ErrAuthenticationUnmet)
	require.Equal(t, &rp.StepUpChallenge{ACRValues: []string{"gold", "silver"}, MaxAge: new(5 * time.Second)}, serverError.StepUp)

	p.userInfoStepUp, p.acr = false, "gold"

	result = login(t, p, client, rp.WithStepUp(serverError.StepUp))
	assert.Equal(t, "gold", result.ACR)

	_, err = client.UserInfo(t.Context(), result)
	require.NoError(t, err)
}

func only(values url.Values, names ...string) url.Values {
	selected := url.Values{}
	for _, name := range names {
		selected[name] = values[name]
	}

	return selected
}
