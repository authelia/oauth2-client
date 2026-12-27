// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

func TestSignedResponse(t *testing.T) {
	t.Run("ShouldSignInWithEachMode", func(t *testing.T) {
		for mode, delivery := range map[ResponseMode]ResponseMode{
			ResponseModeJWT:         ResponseModeQuery,
			ResponseModeQueryJWT:    ResponseModeQuery,
			ResponseModeFormPostJWT: ResponseModeFormPost,
		} {
			t.Run(string(mode), func(t *testing.T) {
				test := newCallbackTest(t, nil)

				request, err := test.client.Authorize(t.Context(), testRedirectURI, WithResponseMode(mode))
				require.NoError(t, err)

				state := request.State
				assert.Equal(t, string(mode), queryOf(t, request.URL).Get(paramResponseMode))
				assert.Equal(t, mode, state.ResponseMode)
				assert.Equal(t, 3, state.Version)

				stored, err := json.Marshal(state)
				require.NoError(t, err)

				var loaded State

				require.NoError(t, json.Unmarshal(stored, &loaded))

				test.respond(http.StatusOK, test.tokens(t, state, nil))

				result, err := test.client.Callback(t.Context(), loaded, delivery, responseValues(test.response(t, state, nil)))
				require.NoError(t, err)

				assert.Equal(t, 1, result.Version)
				assert.NotNil(t, result.IDToken)
				require.Len(t, test.tokenForms(), 1)
				assert.Equal(t, testCode, test.tokenForms()[0].Get(paramCode))
				assert.Equal(t, state.CodeVerifier, test.tokenForms()[0].Get(paramCodeVerifier))
			})
		}
	})

	t.Run("ShouldSignInWithTheConfiguredMode", func(t *testing.T) {
		for _, mode := range signedModes {
			_, state := newSignedResponseTest(t, mode, nil)

			assert.Equal(t, mode, state.ResponseMode)
			assert.Equal(t, 3, state.Version)
		}
	})

	t.Run("ShouldAcceptTheParameterOfTheMode", func(t *testing.T) {
		test := newCallbackTest(t, nil)
		state := test.authorize(t, WithParameter(paramResponseMode, string(ResponseModeQueryJWT)))

		assert.Equal(t, ResponseModeQueryJWT, state.ResponseMode)
	})

	t.Run("ShouldRefuseAFormPostModeWhichArrivesInTheQuery", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeFormPostJWT, nil)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, nil)))

		require.ErrorIs(t, err, ErrResponseModeMismatch)
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldNotAcceptFragmentModes", func(t *testing.T) {
		test := newCallbackTest(t, nil)

		for _, mode := range []ResponseMode{"fragment", "fragment.jwt"} {
			_, err := test.client.Authorize(t.Context(), testRedirectURI, WithResponseMode(mode))
			assert.ErrorIs(t, err, ErrOptionInvalid)

			config := test.provider.config()
			config.ResponseMode = mode

			_, err = NewClient(config)
			assert.ErrorIs(t, err, ErrConfigInvalid)
		}
	})

	t.Run("ShouldAccept", func(t *testing.T) {
		testCases := map[string]map[string]any{
			"AnAudienceWithOthersAndNoAuthorizedParty": {claimAudience: []string{"other", "client"}},
			"AnExpiryWithinTheLeeway":                  {claimExpiry: testNow.Add(-59 * time.Second).Unix()},
			"ANotBeforeWithinTheLeeway":                {claimNotBefore: testNow.Add(time.Minute).Unix()},
			"ANullError":                               {paramError: json.RawMessage("null")},
			"AnEmptyError":                             {paramError: ""},
			"AnIssuedAtWhichIsNotChecked":              {claimIssuedAt: "never"},
			"UnknownClaimsOfAnyType":                   {paramSessionState: 1, paramResponse: 2, paramScope: []string{"a"}},
		}

		for name, changes := range testCases {
			t.Run(name, func(t *testing.T) {
				test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

				_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, changes)))
				require.NoError(t, err)
			})
		}
	})

	t.Run("ShouldIgnoreTheOuterParameters", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) { c.RequireIssuerParameter = true })

		values := url.Values{
			paramResponse: {test.response(t, state, nil)},
			paramCode:     {"outer-code", "outer-code"},
			paramState:    {"outer-state"},
			paramIssuer:   {"https://other.example.com"},
			paramError:    {errorAccessDenied, errorAccessDenied},
		}
		original := maps.Clone(values)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, values)
		require.NoError(t, err)

		assert.Equal(t, original, values)
		require.Len(t, test.tokenForms(), 1)
		assert.Equal(t, testCode, test.tokenForms()[0].Get(paramCode))
	})

	t.Run("ShouldTakeOnlyTheKnownParameters", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)
		response := test.response(t, state, map[string]any{paramSessionState: "a", paramResponse: "b", claimNonce: "c"})

		inside, err := test.client.openAuthorizationResponse(t.Context(), state.ResponseMode, responseValues(response))
		require.NoError(t, err)

		assert.Equal(t, url.Values{paramIssuer: {test.provider.URL}, paramCode: {testCode}, paramState: {state.State}, paramSessionState: {"a"}}, inside)
	})

	t.Run("ShouldNotTakeTheCodeFromOutside", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		values := responseValues(test.response(t, state, map[string]any{paramCode: nil}))
		values.Set(paramCode, testCode)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, values)
		require.ErrorIs(t, err, ErrCodeMissing)
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldNotTakeTheStateFromOutside", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		for _, inside := range []any{nil, "other-state"} {
			values := responseValues(test.response(t, state, map[string]any{paramState: inside}))
			values.Set(paramState, state.State)

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, values)
			require.ErrorIs(t, err, ErrStateMismatch)
		}

		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldReturnTheErrorInside", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state,
			map[string]any{paramCode: nil, paramError: errorAccessDenied, paramErrorDescription: "no\u202e", paramErrorURI: "u", paramErrorHint: "h"})))

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, ServerError{Endpoint: EndpointAuthorization, Code: errorAccessDenied, Description: "no", URI: "u", Hint: "h"}, *serverError)
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldRefuseTheErrorOfAnotherState", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state,
			map[string]any{paramCode: nil, paramError: errorAccessDenied, paramState: "other"})))

		var serverError *ServerError

		require.ErrorIs(t, err, ErrStateMismatch)
		assert.False(t, errors.As(err, &serverError))
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldNotTakeAnIDTokenForAResponse", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		idToken := signIDToken(t, test.keys.rsa, algRS256, test.claims(state, nil))

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(idToken))
		require.ErrorIs(t, err, ErrStateMismatch)
		assert.Empty(t, test.tokenForms())
	})
}

func TestSignedResponseRefusals(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	type input struct {
		test   callbackTest
		state  State
		mode   ResponseMode
		values url.Values
	}

	response := func(changes map[string]any) func(*testing.T, *input) {
		return func(t *testing.T, i *input) { i.values = responseValues(i.test.response(t, i.state, changes)) }
	}

	signed := func(key any, alg SigningAlg) func(*testing.T, *input) {
		return func(t *testing.T, i *input) {
			i.values = responseValues(signIDToken(t, key, alg, i.test.responseClaims(i.state, nil)))
		}
	}

	raw := func(payload string) func(*testing.T, *input) {
		return func(t *testing.T, i *input) {
			i.values = responseValues(signPayload(t, i.test.keys.rsa, algRS256, nil, []byte(payload)))
		}
	}

	typed := func(typ string, changes map[string]any) func(*testing.T, *input) {
		return func(t *testing.T, i *input) { i.values = responseValues(i.test.typed(t, i.state, typ, changes)) }
	}

	outer := func(values url.Values) func(*testing.T, *input) {
		return func(_ *testing.T, i *input) { i.values = values }
	}

	notJWS := []error{ErrResponseInvalid, ErrSignatureInvalid}
	invalid := []error{ErrResponseInvalid}
	claim := []error{ErrClaimInvalid}
	issuer := []error{ErrIssuerMismatch}
	events := map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}

	testCases := []struct {
		name    string
		change  func(*testing.T, *input)
		errs    []error
		message string
	}{
		{name: "ShouldRefuseAStateOfVersionOne", change: func(_ *testing.T, i *input) { i.state.Version = 1 }, errs: []error{ErrStateInvalid}},
		{name: "ShouldRefuseAStateChangedToQuery", change: func(_ *testing.T, i *input) {
			i.state.ResponseMode = ResponseModeQuery
			i.values = url.Values{paramCode: {testCode}, paramState: {i.state.State}}
		}, errs: []error{ErrStateInvalid}},
		{name: "ShouldRefuseTheStateBeforeTheDelivery", change: func(_ *testing.T, i *input) {
			i.state.Version, i.mode = 1, ResponseModeFormPost
		}, errs: []error{ErrStateInvalid}},
		{name: "ShouldRefuseAnExpiredState", change: func(_ *testing.T, i *input) {
			i.state.ExpiresAt, i.values = testNow, url.Values{}
		}, errs: []error{ErrStateExpired}},
		{name: "ShouldRefuseAnotherDelivery", change: func(_ *testing.T, i *input) { i.mode = ResponseModeFormPost }, errs: []error{ErrResponseModeMismatch}},
		{name: "ShouldRefuseTheModeAsADelivery", change: func(_ *testing.T, i *input) { i.mode = ResponseModeQueryJWT }, errs: []error{ErrResponseModeMismatch}},
		{name: "ShouldRefuseTheDeliveryBeforeTheResponse", change: func(_ *testing.T, i *input) {
			i.mode, i.values = ResponseModeFormPost, url.Values{}
		}, errs: []error{ErrResponseModeMismatch}},
		{name: "ShouldRefuseNoResponse", change: outer(url.Values{}), errs: invalid},
		{name: "ShouldRefuseAnEmptyResponse", change: outer(url.Values{paramResponse: {""}}), errs: invalid},
		{name: "ShouldRefusePlainParameters", change: func(_ *testing.T, i *input) {
			i.values = url.Values{paramCode: {testCode}, paramState: {i.state.State}, paramIssuer: {i.test.provider.URL}}
		}, errs: invalid},
		{name: "ShouldRefuseAPlainError", change: func(_ *testing.T, i *input) {
			i.values = url.Values{paramError: {errorAccessDenied}, paramState: {i.state.State}, paramIssuer: {i.test.provider.URL}}
		}, errs: invalid},
		{name: "ShouldRefuseARepeatedResponse", change: func(t *testing.T, i *input) {
			good := i.test.response(t, i.state, nil)
			i.values = url.Values{paramResponse: {good, good}}
		}, errs: []error{ErrParameterRepeated}},
		{name: "ShouldRefuseARepetitionBeforeTheContent", change: outer(url.Values{paramResponse: {"", ""}}), errs: []error{ErrParameterRepeated}},
		{name: "ShouldRefuseWhatIsNotAToken", change: outer(responseValues("response-value")), errs: notJWS},
		{name: "ShouldRefuseAnUnsignedResponse", change: func(t *testing.T, i *input) {
			i.values = responseValues(unsigned(t, i.test.responseClaims(i.state, nil)))
		}, errs: notJWS},
		{name: "ShouldRefuseAnEncryptedResponseWhichWasNotAskedFor", change: func(t *testing.T, i *input) {
			keys := newDecryptionKeys(t)
			i.values = responseValues(seal(t, keys, i.test.response(t, i.state, nil)))
		}, errs: notJWS},
		{name: "ShouldRefuseASymmetricSignature", change: signed([]byte("0123456789012345678901234567890123456789"), algHS256), errs: notJWS},
		{name: "ShouldRefuseAnotherAlgorithm", change: func(t *testing.T, i *input) { signed(i.test.keys.ecdsa, algES256)(t, i) }, errs: notJWS},
		{name: "ShouldRefuseAnotherKey", change: signed(other, algRS256), errs: notJWS},
		{name: "ShouldRefuseAnUnknownKey", change: signed(jose.JSONWebKey{Key: other, KeyID: "other"}, algRS256), errs: []error{ErrResponseInvalid, ErrKeyNotFound}},
		{name: "ShouldRefuseTheSignatureBeforeTheKind", change: func(t *testing.T, i *input) {
			i.values = responseValues(signPayload(t, other, algRS256, jwtTypeAccessToken, []byte("{}")))
		}, errs: notJWS},
		{name: "ShouldRefuseAPayloadWhichIsNotAnObject", change: raw(`["a"]`), errs: invalid},
		{name: "ShouldRefuseANullPayload", change: raw(`null`), errs: invalid},
		{name: "ShouldRefuseADuplicateMember", change: raw(`{"state":"a","state":"a"}`), errs: invalid},
		{name: "ShouldRefuseAnAccessToken", change: typed(jwtTypeAccessToken, nil), errs: claim, message: "typ"},
		{name: "ShouldRefuseALogoutToken", change: response(map[string]any{claimEvents: events}), errs: claim, message: "events"},
		{name: "ShouldRefuseTheKindBeforeTheIssuer", change: typed(jwtTypeAccessToken, map[string]any{claimIssuer: "other"}), errs: claim, message: "typ"},
		{name: "ShouldRefuseAnotherIssuer", change: response(map[string]any{claimIssuer: "https://other.example.com"}), errs: issuer},
		{name: "ShouldRefuseAMissingIssuer", change: response(map[string]any{claimIssuer: nil}), errs: issuer},
		{name: "ShouldRefuseAnIssuerWhichIsNotAString", change: response(map[string]any{claimIssuer: 1}), errs: issuer},
		{name: "ShouldRefuseAMissingIssuerWithOneOutside", change: func(t *testing.T, i *input) {
			response(map[string]any{claimIssuer: nil})(t, i)
			i.values.Set(paramIssuer, i.test.provider.URL)
		}, errs: issuer},
		{name: "ShouldRefuseTheIssuerBeforeTheAudience", change: response(map[string]any{claimIssuer: "other", claimAudience: "other"}), errs: issuer},
		{name: "ShouldRefuseAnotherAudience", change: response(map[string]any{claimAudience: "other"}), errs: claim, message: "'aud'"},
		{name: "ShouldRefuseAMissingAudience", change: response(map[string]any{claimAudience: nil}), errs: claim, message: "'aud'"},
		{name: "ShouldRefuseAnAudienceWhichIsNotOfStrings", change: response(map[string]any{claimAudience: []any{"client", 1}}), errs: claim, message: "'aud'"},
		{name: "ShouldRefuseTheAudienceBeforeTheExpiry", change: response(map[string]any{claimAudience: "other", claimExpiry: nil}), errs: claim, message: "'aud'"},
		{name: "ShouldRefuseAMissingExpiry", change: response(map[string]any{claimExpiry: nil}), errs: claim, message: "'exp'"},
		{name: "ShouldRefuseAPassedExpiry", change: response(map[string]any{claimExpiry: testNow.Add(-time.Minute).Unix()}), errs: claim, message: "'exp'"},
		{name: "ShouldRefuseAnExpiryWhichIsNotANumber", change: response(map[string]any{claimExpiry: "4102444800"}), errs: claim, message: "'exp'"},
		{name: "ShouldRefuseTheExpiryBeforeTheNotBefore", change: response(map[string]any{claimExpiry: nil, claimNotBefore: "a"}), errs: claim, message: "'exp'"},
		{name: "ShouldRefuseANotBeforeInTheFuture", change: response(map[string]any{claimNotBefore: testNow.Add(61 * time.Second).Unix()}), errs: claim, message: "'nbf'"},
		{name: "ShouldRefuseANotBeforeWhichIsNotANumber", change: response(map[string]any{claimNotBefore: "0"}), errs: claim, message: "'nbf'"},
		{name: "ShouldRefuseTheNotBeforeBeforeTheTypes", change: response(map[string]any{claimNotBefore: "0", paramCode: 1}), errs: claim, message: "'nbf'"},
		{name: "ShouldRefuseACodeWhichIsNotAString", change: response(map[string]any{paramCode: 1}), errs: invalid, message: "'code'"},
		{name: "ShouldRefuseAStateWhichIsNotAString", change: response(map[string]any{paramState: []string{"a"}}), errs: invalid, message: "'state'"},
		{name: "ShouldRefuseAnErrorWhichIsNotAString", change: response(map[string]any{paramError: map[string]any{}}), errs: invalid, message: "'error'"},
		{name: "ShouldRefuseADescriptionWhichIsNotAString", change: response(map[string]any{paramErrorDescription: false}), errs: invalid, message: "'error_description'"},
		{name: "ShouldRefuseAnErrorURIWhichIsNotAString", change: response(map[string]any{paramErrorURI: 0}), errs: invalid, message: "'error_uri'"},
		{name: "ShouldRefuseAnErrorHintWhichIsNotAString", change: response(map[string]any{paramErrorHint: 0}), errs: invalid, message: "'error_hint'"},
		{name: "ShouldRefuseTheTypesBeforeTheState", change: response(map[string]any{paramState: "other", paramCode: 1}), errs: invalid, message: "'code'"},
		{name: "ShouldRefuseAnotherState", change: response(map[string]any{paramState: "other"}), errs: []error{ErrStateMismatch}},
		{name: "ShouldRefuseANullCode", change: response(map[string]any{paramCode: json.RawMessage("null")}), errs: []error{ErrCodeMissing}},
	}

	all := []error{
		ErrStateInvalid, ErrStateExpired, ErrResponseModeMismatch, ErrParameterRepeated, ErrResponseInvalid,
		ErrSignatureInvalid, ErrDecryptionFailed, ErrKeysUnavailable, ErrIssuerMismatch, ErrIssuerMissing, ErrClaimInvalid,
		ErrStateMismatch, ErrCodeMissing,
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

			i := &input{test: test, state: state, mode: ResponseModeQuery}
			i.values = responseValues(test.response(t, state, nil))

			tc.change(t, i)

			result, err := test.client.Callback(t.Context(), i.state, i.mode, i.values)

			require.Error(t, err)
			assert.Nil(t, result)
			assert.Empty(t, test.tokenForms())
			assertNoSecrets(t, err, state)

			for _, target := range all {
				wanted := false
				for _, e := range tc.errs {
					wanted = wanted || errors.Is(e, target)
				}

				assert.Equalf(t, wanted, errors.Is(err, target), "%v: %v", target, err)
			}

			if tc.message != "" {
				assert.ErrorContains(t, err, tc.message)
			}

			if response := i.values.Get(paramResponse); response != "" {
				assert.NotContains(t, err.Error(), response)
			}
		})
	}
}

func TestSignedResponseKeys(t *testing.T) {
	t.Run("ShouldReportKeysWhichCannotBeObtained", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
				return nil, errors.New("the keys are away")
			})
		})

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, nil)))

		require.ErrorIs(t, err, ErrKeysUnavailable)
		assert.NotErrorIs(t, err, ErrResponseInvalid)
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldFetchNothingForAStateWhichIsRefused", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)
		response := test.response(t, state, nil)

		client, err := NewClient(test.client.config)
		require.NoError(t, err)

		calls := test.provider.calls.Load()
		expired := state
		expired.ExpiresAt = testNow

		_, err = client.Callback(t.Context(), expired, ResponseModeQuery, responseValues(response))
		require.ErrorIs(t, err, ErrStateExpired)
		assert.Equal(t, calls, test.provider.calls.Load())

		_, err = client.Callback(t.Context(), state, ResponseModeQuery, responseValues(response))
		require.NoError(t, err)
	})

	t.Run("ShouldFetchNothingForAResponseWhichCannotBeOpened", func(t *testing.T) {
		keys := newDecryptionKeys(t)
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			c.AuthorizationEncryption = Encryption{Alg: testEncAlg, Enc: testEncEnc}
			c.DecryptionKeys = StaticDecryptionKeys(keys.set())
		})
		response := seal(t, keys, test.response(t, state, nil))

		client, err := NewClient(test.client.config)
		require.NoError(t, err)

		calls := test.provider.calls.Load()

		for name, tc := range map[string]struct {
			values url.Values
			err    error
		}{
			"Undecryptable": {responseValues(test.response(t, state, nil)), ErrDecryptionFailed},
			"Absent":        {url.Values{paramCode: {testCode}, paramState: {state.State}}, ErrResponseInvalid},
			"Repeated":      {url.Values{paramResponse: {response, response}}, ErrParameterRepeated},
		} {
			_, err = client.Callback(t.Context(), state, ResponseModeQuery, tc.values)
			require.ErrorIs(t, err, tc.err, name)
			assert.Equal(t, calls, test.provider.calls.Load(), name)
		}

		_, err = client.Callback(t.Context(), state, ResponseModeQuery, responseValues(response))
		require.NoError(t, err)
		assert.Greater(t, test.provider.calls.Load(), calls)
	})

	t.Run("ShouldNeedASourceOfKeys", func(t *testing.T) {
		for _, scopes := range [][]string{{"profile"}, {ScopeOpenID}} {
			test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) { c.Scopes = []string{"profile"} })
			state.Scopes = scopes

			if scopes[0] == ScopeOpenID {
				state.Nonce = "nonce"
			}

			document := test.provider.metadata()
			delete(document, metadataJWKSURI)

			config := test.client.config
			config.Keys = nil

			test.provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, document))

			client, err := NewClient(config)
			require.NoError(t, err)

			_, err = client.Authorize(t.Context(), testRedirectURI)
			require.ErrorIs(t, err, ErrEndpointMissing)

			_, err = client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, nil)))
			require.ErrorIs(t, err, ErrEndpointMissing)
			assert.Empty(t, test.tokenForms())
		}
	})

	t.Run("ShouldNotFetchTheKeysToAuthorize", func(t *testing.T) {
		newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			c.Keys = keySourceFunc(func(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
				assert.Fail(t, "the keys were fetched")

				return nil, errors.New("the keys are away")
			})
		})
	})
}

func TestEncryptedSignedResponse(t *testing.T) {
	keys := newDecryptionKeys(t)

	encrypted := func(c *Config) {
		c.AuthorizationEncryption = Encryption{Alg: testEncAlg, Enc: testEncEnc}
		c.DecryptionKeys = StaticDecryptionKeys(keys.set())
	}

	t.Run("ShouldSignIn", func(t *testing.T) {
		for _, mode := range signedModes {
			test, state := newSignedResponseTest(t, mode, encrypted)

			delivery := ResponseModeQuery
			if mode == ResponseModeFormPostJWT {
				delivery = ResponseModeFormPost
			}

			_, err := test.client.Callback(t.Context(), state, delivery, responseValues(seal(t, keys, test.response(t, state, nil))))
			require.NoError(t, err)
		}
	})

	t.Run("ShouldSignInAfterReadingTheState", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, encrypted)

		response, err := test.client.ReadCallbackValues(t.Context(), ResponseModeQuery, responseValues(seal(t, keys, test.response(t, state, nil))))
		require.NoError(t, err)
		assert.Equal(t, state.State, response.State())

		_, err = response.Exchange(t.Context(), state)
		require.NoError(t, err)
	})

	t.Run("ShouldDefaultTheContentEncryption", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			c.AuthorizationEncryption = Encryption{Alg: testEncAlg}
			c.DecryptionKeys = StaticDecryptionKeys(keys.set())
		})

		response := encryptTo(t, testEncAlg, encA128CBCHS256, keys.ecdsa.Public(), "ec", test.response(t, state, nil))

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(response))
		require.NoError(t, err)
	})

	testCases := []struct {
		name     string
		response func(test callbackTest, state State) string
		errs     []error
	}{
		{"ShouldRefuseAResponseWhichIsOnlySigned", func(test callbackTest, state State) string {
			return signIDToken(t, test.keys.rsa, algRS256, test.responseClaims(state, nil))
		}, []error{ErrResponseInvalid, ErrDecryptionFailed}},
		{"ShouldRefuseAnotherContentEncryption", func(test callbackTest, state State) string {
			return encryptTo(t, testEncAlg, encA128GCM, keys.ecdsa.Public(), "ec", signIDToken(t, test.keys.rsa, algRS256, test.responseClaims(state, nil)))
		}, []error{ErrResponseInvalid, ErrDecryptionFailed}},
		{"ShouldRefuseContentWhichIsNotSigned", func(test callbackTest, state State) string {
			payload, err := json.Marshal(test.responseClaims(state, nil))
			require.NoError(t, err)

			return seal(t, keys, string(payload))
		}, []error{ErrResponseInvalid, ErrSignatureInvalid}},
		{"ShouldRefuseContentWithTheNoneAlgorithm", func(test callbackTest, state State) string {
			return seal(t, keys, unsigned(t, test.responseClaims(state, nil)))
		}, []error{ErrResponseInvalid, ErrSignatureInvalid}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test, state := newSignedResponseTest(t, ResponseModeQueryJWT, encrypted)

			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(tc.response(test, state)))

			for _, target := range tc.errs {
				require.ErrorIs(t, err, target)
			}

			assert.NotContains(t, err.Error(), testCode)
			assert.Empty(t, test.tokenForms())
		})
	}

	t.Run("ShouldNotQuoteWhatWasDecrypted", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, encrypted)

		for _, changes := range []map[string]any{{claimIssuer: "private-value"}, {claimAudience: "private-value"}, {paramState: "private-value"}} {
			_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(seal(t, keys, test.response(t, state, changes))))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "private-value")
		}

		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldReportDecryptionKeysWhichCannotBeObtained", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, func(c *Config) {
			encrypted(c)
			c.DecryptionKeys = failingDecryptionKeys()
		})

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(seal(t, keys, test.response(t, state, nil))))

		require.ErrorIs(t, err, ErrKeysUnavailable)
		require.ErrorIs(t, err, errDecryptionSource)
		assert.NotErrorIs(t, err, ErrResponseInvalid)
		assert.Empty(t, test.tokenForms())
	})
}

func TestAuthorizationEncryptionShouldNeedASignedResponseMode(t *testing.T) {
	testCases := []struct {
		name       string
		configured ResponseMode
		opts       []AuthorizeOption
		accepted   bool
	}{
		{name: "ShouldRefuseTheDefault"},
		{name: "ShouldRefuseTheQuery", configured: ResponseModeQuery},
		{name: "ShouldRefuseAFormPost", configured: ResponseModeFormPost},
		{name: "ShouldRefuseAPlainModeOfTheRequest", configured: ResponseModeQueryJWT, opts: []AuthorizeOption{WithResponseMode(ResponseModeQuery)}},
		{name: "ShouldRefuseNoModeOfTheRequest", configured: ResponseModeQueryJWT, opts: []AuthorizeOption{WithParameter(paramResponseMode, "")}},
		{name: "ShouldAcceptASignedMode", configured: ResponseModeJWT, accepted: true},
		{name: "ShouldAcceptASignedModeOfTheRequest", opts: []AuthorizeOption{WithResponseMode(ResponseModeFormPostJWT)}, accepted: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, _ := testDPoPKeys(t)
			store := newTestDPoPStore(key)

			test := newCallbackTest(t, func(c *Config) {
				c.ResponseMode = tc.configured
				c.AuthorizationEncryption = Encryption{Alg: testEncAlg}
				c.DecryptionKeys = failingDecryptionKeys()
				c.DPoP = store
			})

			request, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opts...)

			if tc.accepted {
				require.NoError(t, err)
				assert.True(t, request.State.ResponseMode.signed())

				return
			}

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.ErrorContains(t, err, "Config.ResponseMode")
			assert.ErrorContains(t, err, "WithResponseMode")
			assert.Nil(t, request)
			assert.Zero(t, test.provider.calls.Load())
			assert.Empty(t, store.calls())
		})
	}
}

func TestSignedResponseAlgorithms(t *testing.T) {
	list := func(name string, values ...string) func(*testProvider, map[string]any) {
		return func(_ *testProvider, m map[string]any) { m[name] = values }
	}

	encryption := func(c *Config) {
		c.AuthorizationEncryption = Encryption{Alg: testEncAlg, Enc: testEncEnc}
		c.DecryptionKeys = failingDecryptionKeys()
	}

	testCases := []struct {
		name      string
		document  func(*testProvider, map[string]any)
		configure func(*Config)
		message   string
	}{
		{"ShouldNeedAUsableSigningAlgorithm", list(metadataAuthorizationSigningAlgValuesSupported, algHS256, algNone), nil, "authorization response signing algorithm"},
		{"ShouldNeedTheConfiguredSigningAlgorithm", list(metadataAuthorizationSigningAlgValuesSupported, algRS256), func(c *Config) { c.AuthorizationSigningAlg = algES256 }, "authorization response signing algorithm"},
		{"ShouldNeedAPermittedSigningAlgorithm", list(metadataAuthorizationSigningAlgValuesSupported, algRS256), func(c *Config) { c.PermittedSigningAlgs = []SigningAlg{algES256} }, "authorization response signing algorithm"},
		{"ShouldNeedTheEncryptionAlgorithm", list(metadataAuthorizationEncryptionAlgValuesSupported, algRSAOAEP), encryption, "authorization response encryption algorithm"},
		{"ShouldNeedTheContentEncryption", list(metadataAuthorizationEncryptionEncValuesSupported, encA128GCM), encryption, "authorization response encryption algorithm"},
		{"ShouldNeedTheResponseMode", list(metadataResponseModesSupported, string(ResponseModeQuery)), nil, "response mode"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, tc.document, func(c *Config) {
				c.Scopes = []string{"profile"}

				if tc.configure != nil {
					tc.configure(c)
				}
			})

			_, err := test.client.Authorize(t.Context(), testRedirectURI)

			if test.client.config.AuthorizationEncryption.Alg == "" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrOptionInvalid)
			}

			_, err = test.client.Authorize(t.Context(), testRedirectURI, WithResponseMode(ResponseModeQueryJWT), WithPAR())
			require.ErrorIs(t, err, ErrMetadataUnsupported)
			assert.ErrorContains(t, err, tc.message)
			assert.Empty(t, test.par.used())
		})
	}

	t.Run("ShouldSelectTheAdvertisedAlgorithm", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
		}{
			{name: "Advertised", configure: nil},
			{name: "Configured", configure: func(c *Config) {
				c.AuthorizationSigningAlg = algES256
				c.PermittedSigningAlgs = []SigningAlg{algRS256}
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newCallbackTest(t, func(c *Config) {
					c.ResponseMode = ResponseModeQueryJWT
					c.Metadata.AuthorizationSigningAlgValuesSupported = []string{algHS256, algES256}

					if tc.configure != nil {
						tc.configure(c)
					}
				})
				state := test.authorize(t)
				test.respond(http.StatusOK, test.tokens(t, state, nil))

				_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, nil)))
				require.ErrorIs(t, err, ErrSignatureInvalid)

				response := signIDToken(t, test.keys.ecdsa, algES256, test.responseClaims(state, nil))

				_, err = test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(response))
				require.NoError(t, err)
			})
		}
	})

	t.Run("ShouldNeedAUsableSigningAlgorithmForTheResponse", func(t *testing.T) {
		test, state := newSignedResponseTest(t, ResponseModeQueryJWT, nil)

		document := test.provider.metadata()
		document[metadataAuthorizationSigningAlgValuesSupported] = []string{algHS256}

		test.provider.handle(wellKnownOpenID, serveJSON(http.StatusOK, document))
		require.NoError(t, test.client.RefreshMetadata(t.Context()))

		_, err := test.client.Callback(t.Context(), state, ResponseModeQuery, responseValues(test.response(t, state, nil)))

		require.ErrorIs(t, err, ErrMetadataUnsupported)
		assert.ErrorContains(t, err, "authorization response signing algorithm")
		assert.Empty(t, test.tokenForms())
	})

	t.Run("ShouldValidateTheConfiguration", func(t *testing.T) {
		config := newTestProvider(t).config()
		config.AuthorizationEncryption = Encryption{Alg: testEncAlg}

		_, err := NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid)

		config.DecryptionKeys = failingDecryptionKeys()

		client, err := NewClient(config)
		require.NoError(t, err)
		assert.Equal(t, Encryption{Alg: testEncAlg, Enc: encA128CBCHS256}, client.config.AuthorizationEncryption)

		config.AuthorizationEncryption = Encryption{Alg: algRSA15}

		_, err = NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid)

		config.AuthorizationEncryption = Encryption{}
		config.AuthorizationSigningAlg = algHS256

		_, err = NewClient(config)
		require.ErrorIs(t, err, ErrConfigInvalid)
	})

	t.Run("ShouldMergeAndCopyTheMetadata", func(t *testing.T) {
		document := `{"issuer":"https://idp.example.com","authorization_signing_alg_values_supported":["a"],` +
			`"authorization_encryption_alg_values_supported":["b"],"authorization_encryption_enc_values_supported":["c"]}`

		var metadata Metadata

		require.NoError(t, json.Unmarshal([]byte(document), &metadata))

		data, err := json.Marshal(metadata)
		require.NoError(t, err)
		assert.JSONEq(t, document, string(data))

		assert.Equal(t, metadata, mergeMetadata(Metadata{Issuer: metadata.Issuer}, metadata))
		assert.Equal(t, metadata, mergeMetadata(metadata, Metadata{}))

		clone := metadata.clone()
		metadata.AuthorizationSigningAlgValuesSupported[0] = "changed"
		metadata.AuthorizationEncryptionAlgValuesSupported[0] = "changed"
		metadata.AuthorizationEncryptionEncValuesSupported[0] = "changed"

		assert.Equal(t, []string{"a"}, clone.AuthorizationSigningAlgValuesSupported)
		assert.Equal(t, []string{"b"}, clone.AuthorizationEncryptionAlgValuesSupported)
		assert.Equal(t, []string{"c"}, clone.AuthorizationEncryptionEncValuesSupported)
	})
}

func FuzzAuthorizationResponse(f *testing.F) {
	const issuer = "https://idp.example.com"

	keys, err := generateTestKeys()
	require.NoError(f, err)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(f, err)

	client, err := NewClient(Config{
		Issuer:                  issuer,
		ClientID:                "client",
		Auth:                    NoClientSecret(),
		Discovery:               DiscoveryDisabled,
		AuthorizationSigningAlg: algES256,
		Keys:                    StaticKeys(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: keys.ecdsa.Public()}}}),
		Clock:                   func() time.Time { return testNow },
	})
	require.NoError(f, err)

	state := State{
		Version:      3,
		Issuer:       issuer,
		ClientID:     "client",
		RedirectURI:  testRedirectURI,
		State:        "expected-state",
		CodeVerifier: "verifier",
		ResponseMode: ResponseModeQueryJWT,
		CreatedAt:    testNow,
		ExpiresAt:    testNow.Add(time.Minute),
	}

	claims := []byte(`{"iss":"https://idp.example.com","aud":"client","exp":4102444800,"code":"signed-code","state":"expected-state"}`)
	forged := []byte(`{"iss":"https://idp.example.com","aud":"client","exp":4102444800,"code":"forged-code","state":"expected-state"}`)

	expected := url.Values{paramIssuer: {issuer}, paramCode: {"signed-code"}, paramState: {"expected-state"}}
	valid := signPayload(f, keys.ecdsa, algES256, nil, claims)

	inside, err := client.openAuthorizationResponse(f.Context(), state.ResponseMode, responseValues(valid))
	require.NoError(f, err)
	require.Equal(f, expected, inside)

	for _, seed := range []string{
		"", ".", "..", "a.b.c", "a.b.c.d.e", "eyJhbGciOiJub25lIn0.e30.", `{"payload":"e30","signatures":[]}`,
		valid,
		signPayload(f, other, algES256, nil, forged),
		signPayload(f, keys.rsa, algRS256, nil, forged),
		signPayload(f, []byte("0123456789012345678901234567890123456789"), algHS256, nil, forged),
	} {
		f.Add(seed, "code=outer-code&state=expected-state")
	}

	f.Fuzz(func(t *testing.T, response, query string) {
		values, _ := url.ParseQuery(query)
		values.Add(paramResponse, response)

		inside, err := client.openAuthorizationResponse(t.Context(), state.ResponseMode, values)
		if err != nil {
			require.Nil(t, inside)

			return
		}

		require.Equal(t, expected, inside)
	})
}

func newSignedResponseTest(t *testing.T, mode ResponseMode, configure func(*Config)) (callbackTest, State) {
	t.Helper()

	test := newCallbackTest(t, func(c *Config) {
		c.ResponseMode = mode

		if configure != nil {
			configure(c)
		}
	})

	state := test.authorize(t)
	test.respond(http.StatusOK, test.tokens(t, state, nil))

	return test, state
}

func (c callbackTest) responseClaims(state State, changes map[string]any) map[string]any {
	claims := map[string]any{
		claimIssuer:   c.provider.URL,
		claimAudience: "client",
		claimExpiry:   testNow.Add(5 * time.Minute).Unix(),
		paramCode:     testCode,
		paramState:    state.State,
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

func (c callbackTest) response(t *testing.T, state State, changes map[string]any) string {
	t.Helper()

	return signIDToken(t, c.keys.rsa, algRS256, c.responseClaims(state, changes))
}

func (c callbackTest) typed(t *testing.T, state State, typ string, changes map[string]any) string {
	t.Helper()

	payload, err := json.Marshal(c.responseClaims(state, changes))
	require.NoError(t, err)

	return signPayload(t, c.keys.rsa, algRS256, typ, payload)
}

func responseValues(response string) url.Values {
	return url.Values{paramResponse: {response}}
}

func (c callbackTest) tokenForms() (forms []url.Values) {
	c.token.mu.Lock()
	defer c.token.mu.Unlock()

	for _, request := range c.token.requests {
		forms = append(forms, request.form)
	}

	return forms
}
