// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"authelia.com/client/oauth2"
)

func TestSanitizeServerText(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{
			name:     "ShouldRemoveControlCharacters",
			have:     "a\r\nb\x00c",
			expected: "abc",
		},
		{
			name:     "ShouldRemoveFormatCharacters",
			have:     "a\u202eb\u2066c\u200bd\ufeffe",
			expected: "abcde",
		},
		{
			name:     "ShouldRemoveLineAndParagraphSeparators",
			have:     "a\u2028b\u2029c",
			expected: "abc",
		},
		{
			name:     "ShouldKeepOtherText",
			have:     "é 日本 \u05d0 \u00a0!",
			expected: "é 日本 \u05d0 \u00a0!",
		},
		{
			name:     "ShouldTruncateByRunes",
			have:     strings.Repeat("é", 300),
			expected: strings.Repeat("é", 256) + "...",
		},
		{
			name:     "ShouldNotTruncateAtTheLimit",
			have:     strings.Repeat("é", 256),
			expected: strings.Repeat("é", 256),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, oauth2.SanitizeServerText(tc.have))
		})
	}
}

func TestServerErrorError(t *testing.T) {
	testCases := []struct {
		name     string
		have     *oauth2.ServerError
		expected string
	}{
		{
			name: "ShouldIncludeStatusCodeAndFields",
			have: &oauth2.ServerError{
				Endpoint:    oauth2.EndpointToken,
				StatusCode:  400,
				Code:        errorInvalidGrant,
				Description: "expired",
				Hint:        "try again",
			},
			expected: "the token endpoint returned an error response with status code 400: error 'invalid_grant', description 'expired', hint 'try again'",
		},
		{
			name: "ShouldOmitStatusCodeForAuthorizationResponse",
			have: &oauth2.ServerError{
				Endpoint: oauth2.EndpointAuthorization,
				Code:     errorAccessDenied,
				URI:      "https://example.com/error",
			},
			expected: "the authorization endpoint returned an error response: error 'access_denied', uri 'https://example.com/error'",
		},
		{
			name: "ShouldOmitDetailsWhenThereAreNone",
			have: &oauth2.ServerError{
				Endpoint:   oauth2.EndpointUserInfo,
				StatusCode: 500,
			},
			expected: "the userinfo endpoint returned an error response with status code 500",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.EqualError(t, tc.have, tc.expected)
		})
	}
}
