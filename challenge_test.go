// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadStepUpChallenge(t *testing.T) {
	testCases := []struct {
		name     string
		values   []string
		expected *StepUpChallenge
	}{
		{
			name:     "ShouldReadTheACRValues",
			values:   []string{`Bearer error="insufficient_user_authentication", error_description="A different authentication level is required", acr_values="myACR"`},
			expected: &StepUpChallenge{ACRValues: []string{"myACR"}},
		},
		{
			name:     "ShouldReadTheMaxAge",
			values:   []string{`Bearer error="insufficient_user_authentication", max_age="5"`},
			expected: &StepUpChallenge{MaxAge: new(5 * time.Second)},
		},
		{
			name:     "ShouldReadEverythingOfADPoPChallenge",
			values:   []string{`dpop ERROR=insufficient_user_authentication, acr_values="gold silver", max_age=0, scope="a b", algs="ES256"`},
			expected: &StepUpChallenge{ACRValues: []string{"gold", "silver"}, MaxAge: new(time.Duration(0)), Scopes: []string{"a", "b"}},
		},
		{
			name:     "ShouldFindItAmongOthers",
			values:   []string{`Basic realm="acr_values"`, `Bearer error="invalid_token", max_age=1, DPoP error="insufficient_user_authentication", max_age=2`},
			expected: &StepUpChallenge{MaxAge: new(2 * time.Second)},
		},
		{name: "ShouldReadOneWithoutARequirement", values: []string{`Bearer error="insufficient_user_authentication"`}, expected: &StepUpChallenge{}},
		{name: "ShouldIgnoreNoHeader"},
		{name: "ShouldIgnoreAnotherError", values: []string{`Bearer error="insufficient_scope", acr_values="gold"`}},
		{name: "ShouldIgnoreAnotherScheme", values: []string{`Digest error="insufficient_user_authentication", acr_values="gold"`}},
		{name: "ShouldIgnoreAMaxAgeWhichIsNotANumber", values: []string{`Bearer error="insufficient_user_authentication", max_age="soon"`}},
		{name: "ShouldIgnoreANegativeMaxAge", values: []string{`Bearer error="insufficient_user_authentication", max_age="-1"`}},
		{name: "ShouldIgnoreAMaxAgeWhichIsTooLarge", values: []string{`Bearer error="insufficient_user_authentication", max_age="2147483648"`}},
		{name: "ShouldIgnoreARepeatedParameter", values: []string{`Bearer error="insufficient_user_authentication", max_age=1, max_age=2`}},
		{name: "ShouldIgnoreAMalformedValue", values: []string{`Bearer error="insufficient_user_authentication", acr_values="gold`}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			for _, value := range tc.values {
				header.Add(headerWWWAuthenticate, value)
			}

			challenge, ok := ReadStepUpChallenge(header)

			assert.Equal(t, tc.expected != nil, ok)
			assert.Equal(t, tc.expected, challenge)
		})
	}
}

func TestWithStepUp(t *testing.T) {
	challenge := &StepUpChallenge{ACRValues: []string{"gold", "silver"}, MaxAge: new(time.Minute), Scopes: []string{"admin"}}

	t.Run("ShouldOnlyRequestWithoutOpenID", func(t *testing.T) {
		request, query := newAuthorizeTest(t, nil, func(c *Config) { c.Scopes = []string{"purchase"} }).authorize(t, WithStepUp(challenge))

		assert.Equal(t, "gold silver", query.Get(paramACRValues))
		assert.Equal(t, "60", query.Get(paramMaxAge))
		assert.Equal(t, "purchase", query.Get(paramScope))
		assert.Nil(t, request.State.MaxAge)
	})

	t.Run("ShouldCheckTheMaxAgeWithOpenID", func(t *testing.T) {
		request, _ := newAuthorizeTest(t, nil, nil).authorize(t, WithStepUp(challenge))

		assert.Equal(t, new(int64(60)), request.State.MaxAge)
		assert.Empty(t, request.State.RequiredACR)
	})

	t.Run("ShouldChangeNothingWithoutARequirement", func(t *testing.T) {
		for _, empty := range []*StepUpChallenge{nil, {}} {
			request, query := newAuthorizeTest(t, nil, nil).authorize(t, WithACRValues("tin"), WithMaxAge(time.Second), WithStepUp(empty))

			assert.Equal(t, "tin", query.Get(paramACRValues))
			assert.Equal(t, new(int64(1)), request.State.MaxAge)
		}
	})

	t.Run("ShouldApplyToADeviceAuthorization", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, nil, serveJSON(http.StatusOK, deviceMembers(nil)))

		_, err := test.client.DeviceAuthorize(t.Context(), WithStepUp(challenge))
		require.NoError(t, err)
		assert.Equal(t, "gold silver", test.device.requests[0].form.Get(paramACRValues))
	})
}
