// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestDeviceAuthorize(t *testing.T) {
	t.Run("ShouldSendTheFormWithASecret", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, nil, serveJSON(http.StatusOK, deviceMembers(map[string]any{
			paramVerificationURIComplete: testVerification + "?user_code=" + testUserCode, paramInterval: 7,
		})))

		device, err := test.client.DeviceAuthorize(t.Context(), WithScopes("a b"), WithResources(testResourceA),
			WithParameter(paramAudience, "api"))
		require.NoError(t, err)

		require.Len(t, test.device.requests, 1)
		assert.Equal(t, url.Values{paramScope: {"a b"}, paramResource: {testResourceA}, paramAudience: {"api"}}, test.device.requests[0].form)
		assert.Equal(t, testBasicHeader, test.device.requests[0].header.Get(headerAuthorization))
		assert.Equal(t, &DeviceAuthorization{
			Version:                 1,
			Issuer:                  test.provider.URL,
			ClientID:                "client",
			DeviceCode:              testDeviceCode,
			UserCode:                testUserCode,
			VerificationURI:         testVerification,
			VerificationURIComplete: testVerification + "?user_code=" + testUserCode,
			Interval:                7,
			Scopes:                  []string{"a", "b"},
			Resources:               []string{testResourceA},
			CreatedAt:               testNow,
			ExpiresAt:               testNow.Add(30 * time.Minute),
		}, device)
	})

	t.Run("ShouldSendTheFormWithoutASecret", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, func(c *Config) { c.Auth = NoClientSecret() }, serveJSON(http.StatusOK, deviceMembers(nil)))

		device, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)

		require.Len(t, test.device.requests, 1)
		assert.Equal(t, url.Values{paramScope: {"a"}, paramClientID: {"client"}}, test.device.requests[0].form)
		assert.Empty(t, test.device.requests[0].header.Get(headerAuthorization))
		assert.Equal(t, int64(5), device.Interval)
		assert.Empty(t, device.VerificationURIComplete)
	})

	t.Run("ShouldCountFromBeforeTheRequestInUTC", func(t *testing.T) {
		var clock testClock

		test := newDeviceAuthorizeTest(t, func(c *Config) {
			c.Clock = func() time.Time { return clock.Now().In(time.FixedZone("east", 3600)) }
		}, func(w http.ResponseWriter, r *http.Request) {
			clock.Advance(time.Minute)
			serveJSON(http.StatusOK, deviceMembers(nil))(w, r)
		})

		device, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)

		assert.Equal(t, testNow, device.CreatedAt)
		assert.Equal(t, testNow.Add(30*time.Minute), device.ExpiresAt)
	})

	t.Run("ShouldNotKeepTheMonotonicReading", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, func(c *Config) { c.Clock = time.Now }, serveJSON(http.StatusOK, deviceMembers(nil)))

		device, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)

		assert.Equal(t, device.CreatedAt.Round(0), device.CreatedAt)
		assert.Equal(t, device.ExpiresAt.Round(0), device.ExpiresAt)
	})

	t.Run("ShouldAcceptTheResponse", func(t *testing.T) {
		testCases := []struct {
			name    string
			changes map[string]any
			check   func(t *testing.T, device *DeviceAuthorization)
		}{
			{"ShouldAcceptAVerificationURL", map[string]any{paramVerificationURI: nil, paramVerificationURL: testVerification + "/g"}, func(t *testing.T, device *DeviceAuthorization) {
				assert.Equal(t, testVerification+"/g", device.VerificationURI)
			}},
			{"ShouldPreferTheVerificationURI", map[string]any{paramVerificationURL: testVerification + "/g"}, func(t *testing.T, device *DeviceAuthorization) {
				assert.Equal(t, testVerification, device.VerificationURI)
			}},
			{"ShouldAcceptNumericStrings", map[string]any{paramExpiresIn: "60", paramInterval: "7"}, func(t *testing.T, device *DeviceAuthorization) {
				assert.Equal(t, testNow.Add(time.Minute), device.ExpiresAt)
				assert.Equal(t, int64(7), device.Interval)
			}},
			{"ShouldCapTheLifetime", map[string]any{paramExpiresIn: 1e300}, func(t *testing.T, device *DeviceAuthorization) {
				assert.Equal(t, testNow.Add(math.MaxInt32*time.Second), device.ExpiresAt)
			}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDeviceAuthorizeTest(t, nil, serveJSON(http.StatusOK, deviceMembers(tc.changes)))

				device, err := test.client.DeviceAuthorize(t.Context())
				require.NoError(t, err)

				tc.check(t, device)
			})
		}
	})

	testCases := []struct {
		name     string
		value    string
		expected int64
	}{
		{"Null", `null`, 5},
		{"Empty", `""`, 5},
		{"Zero", `0`, 5},
		{"Negative", `-3`, 5},
		{"BelowOne", `0.5`, 5},
		{"One", `1`, 1},
		{"Fraction", `7.2`, 8},
		{"FractionString", `"1.5"`, 2},
		{"Largest", `2147483647`, math.MaxInt32},
		{"TooLarge", `1e12`, math.MaxInt32},
		{"InfiniteString", `"Inf"`, math.MaxInt32},
		{"Text", `"soon"`, 0},
		{"NotANumber", `"NaN"`, 0},
		{"Boolean", `true`, 0},
		{"Array", `[5]`, 0},
	}

	for _, tc := range testCases {
		t.Run("ShouldReadTheInterval"+tc.name, func(t *testing.T) {
			members := deviceMembers(map[string]any{paramInterval: json.RawMessage(tc.value)})
			test := newDeviceAuthorizeTest(t, nil, serveJSON(http.StatusOK, members))

			device, err := test.client.DeviceAuthorize(t.Context())

			if tc.expected == 0 {
				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.Nil(t, device)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, device.Interval)
		})
	}

	invalid := map[string]map[string]any{
		"MissingDeviceCode": {paramDeviceCode: nil},
		"EmptyDeviceCode":   {paramDeviceCode: ""},
		"MissingUserCode":   {paramUserCode: nil},
		"MissingURI":        {paramVerificationURI: nil},
		"MissingExpiresIn":  {paramExpiresIn: nil},
		"ZeroExpiresIn":     {paramExpiresIn: 0},
		"EmptyExpiresIn":    {paramExpiresIn: ""},
		"TextExpiresIn":     {paramExpiresIn: "soon"},
		"NumberDeviceCode":  {paramDeviceCode: 1},
		"NumberUserCode":    {paramUserCode: 1},
		"NumberURI":         {paramVerificationURI: 1},
		"NumberURL":         {paramVerificationURI: nil, paramVerificationURL: 1},
		"NumberComplete":    {paramVerificationURIComplete: 1},
		"ControlUserCode":   {paramUserCode: "AB\x1b[2J"},
		"FormatUserCode":    {paramUserCode: "AB\u202eCD"},
		"SeparatorUserCode": {paramUserCode: "AB\u2028CD"},
		"FormatURI":         {paramVerificationURI: testVerification + "/\u202egnp"},
		"FormatComplete":    {paramVerificationURIComplete: testVerification + "/\u200b"},
		"UserInfoURI":       {paramVerificationURI: "https://idp.example.com@evil.example/"},
		"EmptyUserInfoURI":  {paramVerificationURI: "https://@evil.example/"},
		"UserInfoComplete":  {paramVerificationURIComplete: "https://a:b@evil.example/"},
	}

	insecure := map[string]map[string]any{
		"HTTPURI":            {paramVerificationURI: "http://issuer.example/verify"},
		"LoopbackURI":        {paramVerificationURI: "http://127.0.0.1/verify"},
		"FileURI":            {paramVerificationURI: "file:///etc/passwd"},
		"JavaScriptURI":      {paramVerificationURI: "javascript:alert(1)"},
		"RelativeURI":        {paramVerificationURI: "/verify"},
		"HTTPComplete":       {paramVerificationURIComplete: "http://issuer.example/verify"},
		"JavaScriptComplete": {paramVerificationURIComplete: "javascript:alert(1)"},
	}

	for kind, cases := range map[bool]map[string]map[string]any{false: invalid, true: insecure} {
		for name, changes := range cases {
			t.Run("ShouldRefuse"+name, func(t *testing.T) {
				test := newDeviceAuthorizeTest(t, nil, serveJSON(http.StatusOK, deviceMembers(changes)))

				device, err := test.client.DeviceAuthorize(t.Context())

				require.ErrorIs(t, err, ErrResponseInvalid)
				assert.Equal(t, kind, errors.Is(err, ErrURLInsecure))
				assert.Nil(t, device)
				assert.NotContains(t, err.Error(), testDeviceCode)
				assert.NotContains(t, err.Error(), testUserCode)
				assert.NotContains(t, err.Error(), "evil")
			})
		}
	}

	t.Run("ShouldAllowALoopbackURIWhenConfigured", func(t *testing.T) {
		test := newDeviceAuthorizeTest(t, func(c *Config) { c.AllowInsecureLoopback = true },
			serveJSON(http.StatusOK, deviceMembers(map[string]any{paramVerificationURI: "http://127.0.0.1/verify"})))

		_, err := test.client.DeviceAuthorize(t.Context())
		require.NoError(t, err)
	})

	for _, name := range []string{paramUserCode, paramVerificationURI, paramVerificationURIComplete} {
		t.Run("ShouldRefuseInvalidUTF8In_"+name, func(t *testing.T) {
			form := url.Values{
				paramDeviceCode: {testDeviceCode}, paramUserCode: {testUserCode}, paramVerificationURI: {testVerification},
				paramVerificationURIComplete: {testVerification + "?c=1"}, paramExpiresIn: {"60"},
			}
			form.Set(name, form.Get(name)+"\x9b2J")

			test := newDeviceAuthorizeTest(t, nil, serveContent(http.StatusOK, contentTypeForm, form.Encode()))

			device, err := test.client.DeviceAuthorize(t.Context())

			require.ErrorIs(t, err, ErrResponseInvalid)
			assert.Contains(t, err.Error(), "utf-8")
			assert.Nil(t, device)
			assert.NotContains(t, err.Error(), testDeviceCode)
			assert.NotContains(t, err.Error(), testUserCode)
		})
	}

	t.Run("ShouldRefuseAnUnreadableBody", func(t *testing.T) {
		testCases := []struct {
			name     string
			respond  http.HandlerFunc
			expected error
			message  string
		}{
			{"ShouldRefuseABodyWhichIsNotJSON", serveContent(http.StatusOK, contentTypeJSON, testDeviceCode), ErrResponseInvalid, "cannot be parsed"},
			{"ShouldRefuseARepeatedMember", serveContent(http.StatusOK, contentTypeJSON, `{"device_code":"`+testDeviceCode+
				`","user_code":"u","verification_uri":"`+testVerification+`","expires_in":60,"user_code":"v"}`), ErrResponseInvalid, "cannot be parsed"},
			{"ShouldLimitTheResponse", serveJSON(http.StatusOK, deviceMembers(map[string]any{"padding": strings.Repeat("a", 64<<10)})), ErrResponseTooLarge, "the limit is 65536 bytes"},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDeviceAuthorizeTest(t, nil, tc.respond)

				device, err := test.client.DeviceAuthorize(t.Context())

				require.ErrorIs(t, err, tc.expected)
				assert.Contains(t, err.Error(), tc.message)
				assert.Nil(t, device)
				assert.NotContains(t, err.Error(), testDeviceCode)
			})
		}
	})

	t.Run("ShouldReturnTheErrorOfTheServer", func(t *testing.T) {
		testCases := []struct {
			name   string
			status int
			code   string
		}{
			{"ShouldReturnAServerError", http.StatusBadRequest, errorUnauthorizedClient},
			{"ShouldReturnAServerErrorOfASuccessfulStatus", http.StatusOK, errorUnauthorizedClient},
			{"ShouldReturnAServerErrorWithoutACode", http.StatusInternalServerError, ""},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				members := deviceMembers(nil)
				if tc.code != "" {
					members[paramError] = tc.code
				}

				test := newDeviceAuthorizeTest(t, nil, serveJSON(tc.status, members))

				device, err := test.client.DeviceAuthorize(t.Context())

				var server *ServerError

				require.ErrorAs(t, err, &server)
				assert.Equal(t, EndpointDeviceAuthorization, server.Endpoint)
				assert.Equal(t, tc.status, server.StatusCode)
				assert.Equal(t, tc.code, server.Code)
				assert.Nil(t, device)
				assert.Len(t, test.device.requests, 1)
			})
		}
	})

	t.Run("ShouldRefuseAnUnusableConfiguration", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
			opts      []DeviceAuthorizeOption
			expected  error
		}{
			{"ShouldNeedATokenEndpoint", func(c *Config) {
				c.Discovery = DiscoveryDisabled
				c.Metadata = Metadata{DeviceAuthorizationEndpoint: c.Metadata.DeviceAuthorizationEndpoint}
			}, nil, ErrEndpointMissing},
			{"ShouldNeedADeviceAuthorizationEndpoint", func(c *Config) { c.Metadata.DeviceAuthorizationEndpoint = "" }, nil, ErrEndpointMissing},
			{"ShouldNeedTheKeys", func(c *Config) { c.Keys = failingKeys{err: errDeviceKeys} }, []DeviceAuthorizeOption{WithScopes(ScopeOpenID)}, ErrKeysUnavailable},
			{"ShouldRefuseAnInvalidOption", nil, []DeviceAuthorizeOption{WithParameter(paramDeviceCode, "x")}, ErrOptionInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				test := newDeviceAuthorizeTest(t, tc.configure, serveJSON(http.StatusOK, deviceMembers(nil)))

				device, err := test.client.DeviceAuthorize(t.Context(), tc.opts...)

				require.ErrorIs(t, err, tc.expected)
				assert.Nil(t, device)
				assert.Empty(t, test.device.requests)
			})
		}
	})

	t.Run("ShouldRefuseAnInsecureDiscoveredEndpoint", func(t *testing.T) {
		provider := newTestProvider(t)
		metadata := provider.metadata()
		metadata[metadataDeviceAuthorizationEndpoint] = "http://issuer.example/device"
		provider.handle(wellKnownOAuth2, serveJSON(http.StatusOK, metadata))

		config := provider.config()
		config.Scopes = nil

		_, err := newTestClient(t, config).DeviceAuthorize(t.Context())

		require.ErrorIs(t, err, ErrURLInsecure)
	})
}

func TestDeviceAuthorization(t *testing.T) {
	device := newTestDevice("https://issuer.example")

	t.Run("ShouldRoundTripThroughJSON", func(t *testing.T) {
		data, err := json.Marshal(device)
		require.NoError(t, err)

		decoded := &DeviceAuthorization{}

		require.NoError(t, json.Unmarshal(data, decoded))
		assert.Equal(t, device, decoded)

		data, err = jsonv2.Marshal(device)
		require.NoError(t, err)

		decoded = &DeviceAuthorization{}

		require.NoError(t, jsonv2.Unmarshal(data, decoded))
		assert.Equal(t, device, decoded)

		var members map[string]any

		require.NoError(t, json.Unmarshal(data, &members))
		assert.ElementsMatch(t, []string{
			"version", "issuer", paramClientID, paramDeviceCode, paramUserCode, paramVerificationURI, paramVerificationURIComplete,
			paramInterval, "scopes", "resources", "created_at", "expires_at",
		}, slices.Collect(maps.Keys(members)))
	})

	check := func(t *testing.T, output string) {
		t.Helper()

		assert.NotContains(t, output, "secret-")
		assert.NotContains(t, output, "user_code=")

		for _, expected := range []string{"https://issuer.example", "client", testVerification, "2026-01-02T03:34:05Z", "[a]"} {
			assert.Contains(t, output, expected)
		}
	}

	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%d", "%t", "%f", "%10.2v"} {
		testCases := []struct {
			name string
			have any
		}{{name: "Value", have: *device}, {name: "Pointer", have: device}, {name: "Slice", have: []DeviceAuthorization{*device}}}

		for _, tc := range testCases {
			t.Run("ShouldRedact"+tc.name+format, func(t *testing.T) {
				check(t, fmt.Sprintf(format, tc.have))
			})
		}
	}

	t.Run("ShouldRedactTheQueryOfTheVerificationURI", func(t *testing.T) {
		queried := *device
		queried.VerificationURI = "https://secret-name@issuer.example/verify?user_code=secret-user-code#secret-fragment"

		check(t, queried.String())

		for _, output := range logged(queried) {
			check(t, output)
		}
	})

	for _, format := range []string{"%q", "%x", "%X"} {
		t.Run("ShouldRedact"+format, func(t *testing.T) {
			assert.Equal(t, device.String(), fmt.Sprintf(format, *device))
		})
	}

	testCases := []struct {
		name string
		have any
	}{{name: "Value", have: *device}, {name: "Pointer", have: device}}

	for _, tc := range testCases {
		for handler, output := range logged(tc.have) {
			t.Run("ShouldRedactFromLogs"+tc.name+handler, func(t *testing.T) {
				check(t, output)
			})
		}
	}
}

func TestDeviceWait(t *testing.T) {
	t.Run("ShouldWaitUntilTheUserAnswers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, replyPending, replyPending, replyTokens)
			device := test.device()

			result, err := test.client.DeviceWait(t.Context(), device)
			require.NoError(t, err)

			assert.Equal(t, seconds(5, 10, 15), test.times)
			assert.Equal(t, &Result{
				Version:       1,
				Issuer:        "https://issuer.example",
				ClientID:      "client",
				Token:         Token{AccessToken: testAccessToken, TokenType: tokenTypeBearer, Scopes: []string{"a"}},
				Scopes:        []string{"a"},
				GrantedScopes: []string{"a"},
				Resources:     []string{testResourceA},
			}, result)

			for _, request := range test.requests {
				assert.Equal(t, url.Values{
					paramGrantType:  {grantTypeDeviceCode},
					paramDeviceCode: {testDeviceCode},
					paramResource:   {testResourceA},
				}, request.form)
				assert.Equal(t, testBasicHeader, request.header.Get(headerAuthorization))
			}

			assert.Equal(t, test.device(), device)
		})
	})

	unavailable := replyWith(http.StatusServiceUnavailable, "text/html", strings.NewReader("<html>"))

	cut := func(status int) reply {
		return replyWith(status, contentTypeJSON, iotest.ErrReader(io.ErrUnexpectedEOF))
	}

	testCases := []deviceWaitCase{
		{name: "ShouldSlowDownForEveryLaterRequest", replies: []reply{replySlowDown, replySlowDown, replyPending, replyTokens}, times: seconds(5, 15, 30, 45)},
		{name: "ShouldSlowDownForASuccessfulStatus", replies: []reply{replyJSON(http.StatusOK, map[string]any{paramError: errorSlowDown}), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldContinueForAPendingSuccessfulStatus", replies: []reply{replyJSON(http.StatusOK, map[string]any{paramError: errorAuthorizationPending}), replyTokens}, times: seconds(5, 10)},
		{name: "ShouldContinueForAPendingServerFailureStatus", replies: []reply{replyJSON(http.StatusServiceUnavailable, map[string]any{paramError: errorAuthorizationPending}), replyTokens}, times: seconds(5, 10)},
		{name: "ShouldReturnADenial", fails: true, replies: []reply{replyError(errorAccessDenied)}, times: seconds(5), err: []error{ErrDeviceDenied}, code: errorAccessDenied},
		{name: "ShouldReturnAnExpiryOfTheServer", fails: true, replies: []reply{replyError(errorExpiredToken)}, times: seconds(5), err: []error{ErrDeviceExpired}, code: errorExpiredToken},
		{name: "ShouldEndForAnInvalidGrant", fails: true, replies: []reply{replyError(errorInvalidGrant)}, times: seconds(5), code: errorInvalidGrant},
		{name: "ShouldBackOffAfterATimeout", replies: []reply{replyTimeout, replyPending, replyTokens}, times: seconds(5, 15, 20)},
		{name: "ShouldDoubleTheRaisedInterval", replies: []reply{replySlowDown, replyTimeout, replyPending, replyTokens}, times: seconds(5, 15, 35, 45)},
		{name: "ShouldKeepTheSlowDownAfterAFailure", replies: []reply{replyTimeout, replySlowDown, replyTokens}, times: seconds(5, 15, 25)},
		{name: "ShouldReturnTheFifthFailure", fails: true, replies: []reply{replyTimeout}, times: seconds(5, 15, 35, 75, 155), err: []error{context.DeadlineExceeded}},
		{
			name: "ShouldCountOnlyFailuresInARow",
			replies: []reply{
				replyTimeout, replyTimeout, replyTimeout, replyTimeout, replyPending,
				replyTimeout, replyTimeout, replyTimeout, replyTimeout, replyTokens,
			},
			times: seconds(5, 15, 35, 75, 155, 160, 170, 190, 230, 310),
		},
		{name: "ShouldRetryAServerFailureWithoutACode", replies: []reply{unavailable, replyTokens}, times: seconds(5, 15)},
		{name: "ShouldRetryTooManyRequestsWithoutACode", replies: []reply{replyJSON(http.StatusTooManyRequests, nil), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldReturnTheFifthServerFailure", fails: true, replies: []reply{replyJSON(http.StatusInternalServerError, nil)}, times: seconds(5, 15, 35, 75, 155), status: http.StatusInternalServerError},
		{name: "ShouldRetryABodyWhichCannotBeRead", replies: []reply{replyWith(http.StatusOK, contentTypeJSON, iotest.ErrReader(io.ErrUnexpectedEOF)), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldRetryAnErrorBodyWhichCannotBeRead", replies: []reply{cut(http.StatusBadRequest), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldRetryARejectionWhichCannotBeRead", replies: []reply{cut(http.StatusUnauthorized), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldReturnTheFifthErrorBodyWhichCannotBeRead", fails: true, replies: []reply{cut(http.StatusBadRequest)}, times: seconds(5, 15, 35, 75, 155), err: []error{io.ErrUnexpectedEOF}, status: http.StatusBadRequest},
		{name: "ShouldEndForAnErrorBodyWhichIsTooLarge", fails: true, replies: []reply{replyWith(http.StatusBadRequest, contentTypeJSON, strings.NewReader(strings.Repeat("a", 1<<20+1)))}, times: seconds(5), status: http.StatusBadRequest},
		{name: "ShouldRetryAServerFailureWhichIsTooLarge", replies: []reply{replyWith(http.StatusServiceUnavailable, contentTypeJSON, strings.NewReader(strings.Repeat("a", 1<<20+1))), replyTokens}, times: seconds(5, 15)},
		{name: "ShouldEndForAServerFailureWithACode", fails: true, replies: []reply{replyJSON(http.StatusServiceUnavailable, map[string]any{paramError: errorTemporarilyUnavailable})}, times: seconds(5), code: errorTemporarilyUnavailable},
		{name: "ShouldEndForNotFoundWithoutACode", fails: true, replies: []reply{replyJSON(http.StatusNotFound, nil)}, times: seconds(5), status: http.StatusNotFound},
		{name: "ShouldEndForARefusedRedirect", fails: true, replies: []reply{replyWith(http.StatusTemporaryRedirect, contentTypeJSON, strings.NewReader(""), "Location", "https://other.example/token")}, times: seconds(5), err: []error{ErrRedirectRefused}},
		{name: "ShouldEndForAResponseWhichIsTooLarge", fails: true, replies: []reply{replyWith(http.StatusOK, contentTypeJSON, strings.NewReader(strings.Repeat("a", 1<<20+1)))}, times: seconds(5), err: []error{ErrResponseTooLarge}},
		{name: "ShouldEndForAnInvalidResponse", fails: true, replies: []reply{replyJSON(http.StatusOK, map[string]any{paramTokenType: tokenTypeBearer})}, times: seconds(5), err: []error{ErrResponseInvalid}},
		{name: "ShouldEndForAResponseWhichCannotBeParsed", fails: true, replies: []reply{replyWith(http.StatusOK, contentTypeJSON, strings.NewReader("<html>"))}, times: seconds(5), err: []error{ErrResponseInvalid}},
		{name: "ShouldNotWaitBeyondTheExpiry", fails: true, interval: 10, expires: 5 * time.Second, replies: []reply{replyTokens}, err: []error{ErrDeviceExpired}, elapsed: 5 * time.Second},
		{name: "ShouldNotRequestAtTheExpiry", fails: true, expires: 10 * time.Second, replies: []reply{replyPending}, times: seconds(5), err: []error{ErrDeviceExpired}},
		{name: "ShouldNotBackOffBeyondTheExpiry", fails: true, expires: 12 * time.Second, replies: []reply{replyTimeout}, times: seconds(5), err: []error{ErrDeviceExpired}, elapsed: 12 * time.Second},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, tc.run)
		})
	}

	t.Run("ShouldWaitTheTimeToTheExpiryForTheLargestInterval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, func(c *Config) { c.Clock = func() time.Time { return testNow } }, replyTimeout)
			device := test.device()
			device.Interval, device.ExpiresAt = math.MaxInt32, testNow.Add(100*time.Second)

			_, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrDeviceExpired)
			assert.Empty(t, test.times)
			assert.Equal(t, 100*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldNotOverflowADoubledInterval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil)

			err := test.client.waitToPoll(t.Context(), math.MaxInt32<<4, testNow.Add(100*time.Second))

			require.ErrorIs(t, err, ErrDeviceExpired)
			assert.Equal(t, 100*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldNotPollEarlyWhenTheClockIsSetBack", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, replyTokens)
			device := test.device()
			device.Interval, device.ExpiresAt = 10, testNow.Add(5*time.Second)

			go func() {
				time.Sleep(time.Second)

				test.mu.Lock()
				defer test.mu.Unlock()

				test.slept = -time.Hour
			}()

			_, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrDeviceExpired)
			assert.Empty(t, test.times)
			assert.Equal(t, 5*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldExpireAfterASleep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, replyTokens)

			go func() {
				time.Sleep(time.Second)

				test.mu.Lock()
				defer test.mu.Unlock()

				test.slept = time.Hour
			}()

			_, err := test.client.DeviceWait(t.Context(), test.device())

			require.ErrorIs(t, err, ErrDeviceExpired)
			assert.Empty(t, test.times)
			assert.Equal(t, 5*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldEndWhenTheAuthenticationFails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls int

			test := newDeviceTest(t, func(c *Config) {
				c.Auth = authFunc(func(*AuthRequest) error {
					calls++

					return &url.Error{Op: "Post", URL: "https://signer.example", Err: context.DeadlineExceeded}
				})
			}, replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device())

			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, 1, calls)
			assert.Empty(t, test.times)
			assert.Equal(t, 5*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldTryBothMethodsForTheFirstPollOnly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) },
				replyJSON(http.StatusUnauthorized, map[string]any{paramError: errorInvalidClient}), replyPending, replyPending, replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device())
			require.NoError(t, err)

			assert.Equal(t, seconds(5, 5, 10, 15), test.times)

			methods := make([]string, 0, len(test.requests))
			for _, request := range test.requests {
				methods = append(methods, request.used())
			}

			assert.Equal(t, []string{methodClientSecretBasic, methodClientSecretPost, methodClientSecretPost, methodClientSecretPost}, methods)
		})
	})

	t.Run("ShouldRetryWhenTheSecondMethodGetsNoResponse", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) },
				replyJSON(http.StatusUnauthorized, nil), replyTimeout, replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device())
			require.NoError(t, err)

			assert.Equal(t, seconds(5, 5, 15), test.times)
		})
	})

	t.Run("ShouldEndWhenBothMethodsAreRejected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) },
				replyJSON(http.StatusUnauthorized, map[string]any{paramError: errorInvalidClient}))

			_, err := test.client.DeviceWait(t.Context(), test.device())

			var server *ServerError

			require.ErrorAs(t, err, &server)
			assert.Equal(t, errorInvalidClient, server.Code)
			assert.Equal(t, seconds(5, 5), test.times)
		})
	})

	t.Run("ShouldRetryAnUnreadableRejection", func(t *testing.T) {
		testCases := []struct {
			name    string
			replies []reply
		}{
			{name: "ShouldRetryWhenTheFirstRejectionCannotBeRead", replies: []reply{cut(http.StatusUnauthorized), replyError(errorInvalidClient)}},
			{name: "ShouldRetryWhenTheSecondRejectionCannotBeRead", replies: []reply{replyError(errorInvalidClient), cut(http.StatusUnauthorized)}},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					test := newDeviceTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) }, append(tc.replies, replyTokens)...)

					_, err := test.client.DeviceWait(t.Context(), test.device())
					require.NoError(t, err)

					assert.Equal(t, seconds(5, 5, 15), test.times)
				})
			})
		}
	})

	t.Run("ShouldRetryWhenBothRejectionsCannotBeRead", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, func(c *Config) { c.Auth = ClientSecretTryBoth(testSecret) },
				cut(http.StatusUnauthorized), cut(http.StatusUnauthorized), replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device())
			require.NoError(t, err)

			assert.Equal(t, seconds(5, 5, 15), test.times)
		})
	})

	t.Run("ShouldNotChangeTheMessageOfAnErrorResponse", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, cut(http.StatusBadRequest))

			_, err := test.client.ClientCredentials(t.Context())

			require.Error(t, err)
			assert.Equal(t, "the token endpoint returned an error response with status code 400", err.Error())
		})
	})

	t.Run("ShouldStayUsableAfterTheContextEnds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, replyPending, replyTokens)
			device := test.device()

			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			defer cancel()

			result, err := test.client.DeviceWait(ctx, device)

			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Nil(t, result)
			assert.Equal(t, 7*time.Second, time.Since(test.start))
			assert.Equal(t, seconds(5), test.times)

			_, err = test.client.DeviceWait(t.Context(), device)
			require.NoError(t, err)

			assert.Equal(t, seconds(5, 12), test.times)
		})
	})

	t.Run("ShouldNotCountARequestWhichTheContextEnded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			test := newDeviceTest(t, nil, replyTimeout, replyTimeout, replyTimeout, replyTimeout,
				func(*http.Request) (*http.Response, error) {
					cancel()

					return nil, io.ErrClosedPipe
				})

			_, err := test.client.DeviceWait(ctx, test.device())

			require.ErrorIs(t, err, context.Canceled)
			assert.Len(t, test.times, 5)
		})
	})

	t.Run("ShouldReturnAFailureToPrepareAtOnce", func(t *testing.T) {
		testCases := []struct {
			name      string
			configure func(*Config)
			scopes    []string
			expected  error
		}{
			{"ShouldNeedATokenEndpoint", func(c *Config) { c.Metadata.TokenEndpoint = "" }, nil, ErrEndpointMissing},
			{"ShouldNeedTheKeys", func(c *Config) { c.Keys = failingKeys{err: errDeviceKeys} }, []string{ScopeOpenID}, ErrKeysUnavailable},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					test := newDeviceTest(t, tc.configure, replyTokens)
					device := test.device()
					device.Scopes = tc.scopes

					_, err := test.client.DeviceWait(t.Context(), device)

					require.ErrorIs(t, err, tc.expected)
					assert.Empty(t, test.times)
					assert.Zero(t, time.Since(test.start))
				})
			})
		}
	})

	keys := newTestKeys(t)
	claims := func(changes map[string]any) map[string]any {
		values := testClaims(map[string]any{claimIssuer: "https://issuer.example", claimAccessTokenHash: testAccessHash})
		delete(values, paramNonce)
		maps.Copy(values, changes)

		return values
	}
	withIDToken := func(token string) reply {
		return replyJSON(http.StatusOK, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: token})
	}

	t.Run("ShouldJudgeTheIDToken", func(t *testing.T) {
		testCases := []struct {
			name     string
			reply    reply
			expected error
		}{
			{"ShouldValidateTheIDToken", withIDToken(signIDToken(t, keys.rsa, algRS256, claims(nil))), nil},
			{"ShouldRequireAnIDToken", replyTokens, ErrIDTokenMissing},
			{"ShouldRefuseAnInvalidIDToken", withIDToken(signIDToken(t, keys.rsa, algRS256, claims(map[string]any{claimAudience: "other"}))), ErrClaimInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					test := newDeviceTest(t, func(c *Config) { c.Keys = testPublicKeys(keys) }, tc.reply)
					device := test.device()
					device.Scopes = []string{ScopeOpenID}

					result, err := test.client.DeviceWait(t.Context(), device)

					assert.Equal(t, seconds(5), test.times)

					if tc.expected != nil {
						require.ErrorIs(t, err, tc.expected)
						assert.Nil(t, result)

						return
					}

					require.NoError(t, err)
					require.NotNil(t, result.IDToken)
					assert.Equal(t, "john", result.IDToken.Claims.Subject())
				})
			})
		}
	})

	t.Run("ShouldNotPollAgainWhenTheKeysFailAfterTheResponse", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &scriptedKeys{keys: testPublicKeys(keys), fails: func(call int) bool { return call > 2 }}
			test := newDeviceTest(t, func(c *Config) { c.Keys = source },
				withIDToken(signIDToken(t, keys.rsa, algRS256, claims(nil))))
			device := test.device()
			device.Scopes = []string{ScopeOpenID}

			_, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrKeysUnavailable)
			require.ErrorIs(t, err, errDeviceKeys)
			assert.Equal(t, seconds(5), test.times)
		})
	})

	t.Run("ShouldRefuseAnUnusableDeviceAuthorization", func(t *testing.T) {
		testCases := []struct {
			name     string
			change   func(d *DeviceAuthorization)
			expected error
		}{
			{"ShouldRefuseAnotherVersion", func(d *DeviceAuthorization) { d.Version = 2 }, ErrDeviceInvalid},
			{"ShouldRefuseAnotherIssuer", func(d *DeviceAuthorization) { d.Issuer = "https://other.example" }, ErrDeviceInvalid},
			{"ShouldRefuseAnotherClient", func(d *DeviceAuthorization) { d.ClientID = "other" }, ErrDeviceInvalid},
			{"ShouldRefuseAnEmptyDeviceCode", func(d *DeviceAuthorization) { d.DeviceCode = "" }, ErrDeviceInvalid},
			{"ShouldRefuseAZeroCreationTime", func(d *DeviceAuthorization) { d.CreatedAt = time.Time{} }, ErrDeviceInvalid},
			{"ShouldRefuseAZeroExpiry", func(d *DeviceAuthorization) { d.ExpiresAt = time.Time{} }, ErrDeviceInvalid},
			{"ShouldRefuseAZeroInterval", func(d *DeviceAuthorization) { d.Interval = 0 }, ErrDeviceInvalid},
			{"ShouldRefuseAHugeInterval", func(d *DeviceAuthorization) { d.Interval = math.MaxInt32 + 1 }, ErrDeviceInvalid},
			{"ShouldRefuseAnExpiredOne", func(d *DeviceAuthorization) { d.ExpiresAt = testNow }, ErrDeviceExpired},
			{"ShouldRefuseNil", nil, ErrDeviceInvalid},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					test := newDeviceTest(t, func(c *Config) { c.Metadata.TokenEndpoint = "" }, replyTokens)

					var device *DeviceAuthorization

					if tc.change != nil {
						device = test.device()
						tc.change(device)
					}

					result, err := test.client.DeviceWait(t.Context(), device)

					require.ErrorIs(t, err, tc.expected)
					assert.Nil(t, result)
					assert.Empty(t, test.times)
					assert.Zero(t, time.Since(test.start))
				})
			})
		}
	})

	t.Run("ShouldReturnTheErrorOfAnOption", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test := newDeviceTest(t, nil, replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device(), func(*deviceWaitOptions) error { return ErrOptionInvalid })

			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.Empty(t, test.times)
		})
	})
}

func TestDeviceWaitShouldObtainTheKeysBeforeEachPoll(t *testing.T) {
	keys := newTestKeys(t)

	openIDTest := func(t *testing.T, source KeySource, replies ...reply) (*deviceTest, *DeviceAuthorization) {
		t.Helper()

		test := newDeviceTest(t, func(c *Config) { c.Keys = source }, replies...)
		device := test.device()
		device.Scopes = []string{ScopeOpenID}

		return test, device
	}

	claims := testClaims(map[string]any{claimIssuer: "https://issuer.example", claimAccessTokenHash: testAccessHash})
	delete(claims, paramNonce)

	replyIDToken := replyJSON(http.StatusOK, map[string]any{
		paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramIDToken: signIDToken(t, keys.rsa, algRS256, claims),
	})

	testCases := []struct {
		name  string
		fails func(call int) bool
		times []time.Duration
	}{
		{"ShouldBackOffWhenTheKeysFail", func(call int) bool { return call == 2 }, seconds(15, 20)},
		{"ShouldKeepBackingOffWhenTheKeysFail", func(call int) bool { return call > 1 && call < 6 }, seconds(155, 160)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				test, device := openIDTest(t, &scriptedKeys{keys: testPublicKeys(keys), fails: tc.fails}, replyPending, replyIDToken)

				result, err := test.client.DeviceWait(t.Context(), device)
				require.NoError(t, err)

				assert.NotNil(t, result.IDToken)
				assert.Equal(t, tc.times, test.times)
			})
		})
	}

	t.Run("ShouldReturnTheFifthFailureOfTheKeysWithoutAPoll", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test, device := openIDTest(t, &scriptedKeys{keys: testPublicKeys(keys), fails: func(call int) bool { return call > 1 }}, replyIDToken)

			result, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrKeysUnavailable)
			assert.Nil(t, result)
			assert.Empty(t, test.times)
			assert.Equal(t, 155*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldCountTheFailuresOfTheKeysAndThePollsTogether", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test, device := openIDTest(t, &scriptedKeys{keys: testPublicKeys(keys), fails: func(call int) bool { return call%2 == 0 }}, replyTimeout)

			_, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrKeysUnavailable)
			assert.Equal(t, seconds(15, 75), test.times)
			assert.Equal(t, 155*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldNotAskForTheKeysWithoutOpenID", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &scriptedKeys{keys: testPublicKeys(keys), fails: func(int) bool { return true }}
			test := newDeviceTest(t, func(c *Config) { c.Keys = source }, replyPending, replyTokens)

			_, err := test.client.DeviceWait(t.Context(), test.device())

			require.NoError(t, err)
			assert.Zero(t, source.calls)
		})
	})

	t.Run("ShouldReturnTheEndOfTheContextWhenTheKeysFail", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			test, device := openIDTest(t, &scriptedKeys{keys: testPublicKeys(keys), fails: func(call int) bool {
				if call == 6 {
					cancel()
				}

				return call > 1
			}}, replyIDToken)

			_, err := test.client.DeviceWait(ctx, device)

			require.ErrorIs(t, err, context.Canceled)
			require.NotErrorIs(t, err, ErrKeysUnavailable)
			assert.Empty(t, test.times)
		})
	})

	t.Run("ShouldNotPollWhenTheCodesExpireWhileTheKeysAreObtained", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			test, device := openIDTest(t, &scriptedKeys{keys: testPublicKeys(keys), fails: func(call int) bool {
				if call == 2 {
					time.Sleep(10 * time.Second)
				}

				return false
			}}, replyIDToken)
			device.ExpiresAt = testNow.Add(15 * time.Second)

			_, err := test.client.DeviceWait(t.Context(), device)

			require.ErrorIs(t, err, ErrDeviceExpired)
			assert.Empty(t, test.times)
			assert.Equal(t, 15*time.Second, time.Since(test.start))
		})
	})

	t.Run("ShouldFollowTheCacheOfTheKeys", func(t *testing.T) {
		testCases := []struct {
			name     string
			failures int
			times    []time.Duration
			fetches  int
			err      error
		}{
			{"ShouldFetchTheKeysAgainAfterTheirCacheEnds", 1, seconds(5, 20), 3, nil},
			{"ShouldNotPollWithoutTheKeysAfterTheirCacheEnds", math.MaxInt, seconds(5), 6, ErrKeysUnavailable},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					document, err := json.Marshal(testPublicKeys(keys).(*staticKeys).set)
					require.NoError(t, err)

					var fetches int

					test, device := openIDTest(t, nil, replyPending, replyIDToken)
					source := NewRemoteKeys(RemoteKeysConfig{
						Lifetime: 8 * time.Second,
						Clock:    test.client.config.Clock,
						HTTPClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
							if fetches++; fetches > 1 && fetches-1 <= tc.failures {
								return replyJSON(http.StatusServiceUnavailable, nil)(req)
							}

							return replyWith(http.StatusOK, contentTypeJSON, bytes.NewReader(document))(req)
						})},
					})
					test.client.keys = source

					result, err := test.client.DeviceWait(t.Context(), device)

					assert.Equal(t, tc.times, test.times)
					assert.Equal(t, tc.fetches, fetches)

					if tc.err != nil {
						require.ErrorIs(t, err, tc.err)
						assert.Nil(t, result)

						return
					}

					require.NoError(t, err)
					assert.NotNil(t, result.IDToken)
				})
			})
		}
	})
}

func FuzzDeviceResponse(f *testing.F) {
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"device_code":"d","user_code":"u","verification_uri":"https://a.example","expires_in":60}`))
	f.Add(http.StatusOK, contentTypeJSON, []byte(`{"device_code":"d","user_code":"u","verification_url":"https://a.example","expires_in":"60","interval":"2"}`))
	f.Add(http.StatusOK, contentTypeForm, []byte("device_code=d&user_code=u&verification_uri=https%3A%2F%2Fa.example&expires_in=60"))
	f.Add(http.StatusBadRequest, contentTypeJSON, []byte(`{"error":"unauthorized_client"}`))
	f.Add(http.StatusOK, contentTypeForm, []byte("device_code=d&user_code=%9B&verification_uri=https%3A%2F%2Fa.example&expires_in=60"))

	client, err := NewClient(Config{Issuer: "https://issuer.example", ClientID: "client", Auth: NoClientSecret()})
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, status int, contentType string, body []byte) {
		device := &DeviceAuthorization{CreatedAt: testNow}

		if err := client.parseDeviceResponse(newTestResponse(status, contentType, string(body)), device); err != nil {
			return
		}

		assert.NotEmpty(t, device.DeviceCode)
		assert.NotEmpty(t, device.UserCode)

		for _, shown := range []string{device.UserCode, device.VerificationURI, device.VerificationURIComplete} {
			assert.True(t, utf8.ValidString(shown), "%q", shown)
		}

		assert.True(t, strings.HasPrefix(strings.ToLower(device.VerificationURI), "https://"), device.VerificationURI)

		if device.VerificationURIComplete != "" {
			assert.True(t, strings.HasPrefix(strings.ToLower(device.VerificationURIComplete), "https://"), device.VerificationURIComplete)
		}

		assert.Positive(t, device.Interval)
		assert.False(t, device.ExpiresAt.Before(testNow))
	})
}

func deviceMembers(changes map[string]any) map[string]any {
	members := map[string]any{
		paramDeviceCode:      testDeviceCode,
		paramUserCode:        testUserCode,
		paramVerificationURI: testVerification,
		paramExpiresIn:       1800,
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

type deviceAuthorizeTest struct {
	client   *Client
	provider *testProvider
	device   *testEndpoint
}

func newDeviceAuthorizeTest(t *testing.T, configure func(*Config), respond http.HandlerFunc) deviceAuthorizeTest {
	t.Helper()

	test := deviceAuthorizeTest{provider: newTestProvider(t), device: &testEndpoint{responses: []http.HandlerFunc{respond}}}
	test.provider.handle("/device", test.device.ServeHTTP)

	config := test.provider.config()
	config.Scopes = []string{"a"}
	config.Keys = testPublicKeys(newTestKeys(t))
	config.Metadata.DeviceAuthorizationEndpoint = test.provider.URL + "/device"

	if configure != nil {
		configure(&config)
	}

	test.client = newTestClient(t, config)

	return test
}

func newTestDevice(clientIssuer string) *DeviceAuthorization {
	return &DeviceAuthorization{
		Version:                 1,
		Issuer:                  clientIssuer,
		ClientID:                "client",
		DeviceCode:              testDeviceCode,
		UserCode:                "secret-user-code",
		VerificationURI:         testVerification,
		VerificationURIComplete: testVerification + "?user_code=secret-user-code",
		Interval:                5,
		Scopes:                  []string{"a"},
		Resources:               []string{testResourceA},
		CreatedAt:               testNow,
		ExpiresAt:               testNow.Add(30 * time.Minute),
	}
}

type reply func(req *http.Request) (*http.Response, error)

func replyWith(status int, contentType string, body io.Reader, header ...string) reply {
	return func(req *http.Request) (*http.Response, error) {
		response := &http.Response{
			StatusCode: status,
			Header:     http.Header{headerContentType: {contentType}},
			Body:       io.NopCloser(body),
			Request:    req,
		}

		if len(header) == 2 {
			response.Header.Set(header[0], header[1])
		}

		return response, nil
	}
}

func replyJSON(status int, members map[string]any) reply {
	return func(req *http.Request) (*http.Response, error) {
		body, err := json.Marshal(members)
		if err != nil {
			return nil, err
		}

		return replyWith(status, contentTypeJSON, strings.NewReader(string(body)))(req)
	}
}

func replyError(code string) reply {
	return replyJSON(http.StatusBadRequest, map[string]any{paramError: code})
}

func replyTimeout(*http.Request) (*http.Response, error) {
	return nil, context.DeadlineExceeded
}

type deviceTest struct {
	client *Client
	start  time.Time

	mu       sync.Mutex
	replies  []reply
	times    []time.Duration
	requests []testRequest

	slept time.Duration
}

func newDeviceTest(t *testing.T, configure func(*Config), replies ...reply) *deviceTest {
	t.Helper()

	test := &deviceTest{start: time.Now(), replies: replies}

	config := Config{
		Issuer:    "https://issuer.example",
		ClientID:  "client",
		Auth:      ClientSecretBasic(testSecret),
		Discovery: DiscoveryDisabled,
		Metadata:  Metadata{TokenEndpoint: "https://issuer.example/token", JWKSURI: "https://issuer.example/jwks"},
		HTTPClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			if err := req.ParseForm(); err != nil {
				return nil, err
			}

			test.mu.Lock()
			test.times = append(test.times, time.Since(test.start))
			test.requests = append(test.requests, testRequest{method: req.Method, header: req.Header.Clone(), form: req.PostForm})
			respond := test.replies[min(len(test.requests), len(test.replies))-1]
			test.mu.Unlock()

			return respond(req)
		})},
		Clock: func() time.Time {
			test.mu.Lock()
			defer test.mu.Unlock()

			return testNow.Add(time.Since(test.start) + test.slept)
		},
	}

	if configure != nil {
		configure(&config)
	}

	var err error

	test.client, err = NewClient(config)
	require.NoError(t, err)

	return test
}

func (d *deviceTest) device() *DeviceAuthorization {
	return newTestDevice("https://issuer.example")
}

func seconds(values ...int) (durations []time.Duration) {
	for _, value := range values {
		durations = append(durations, time.Duration(value)*time.Second)
	}

	return durations
}

type deviceWaitCase struct {
	name     string
	interval int64
	expires  time.Duration
	replies  []reply
	times    []time.Duration
	fails    bool
	err      []error
	code     string
	status   int
	elapsed  time.Duration
}

func (tc deviceWaitCase) run(t *testing.T) {
	test := newDeviceTest(t, nil, tc.replies...)
	device := test.device()

	if tc.interval != 0 {
		device.Interval = tc.interval
	}

	if tc.expires != 0 {
		device.ExpiresAt = testNow.Add(tc.expires)
	}

	result, err := test.client.DeviceWait(t.Context(), device)

	assert.Equal(t, tc.times, test.times)

	if tc.elapsed != 0 {
		assert.Equal(t, tc.elapsed, time.Since(test.start))
	}

	if !tc.fails {
		require.NoError(t, err)
		assert.Equal(t, testAccessToken, result.Token.AccessToken)

		return
	}

	require.Error(t, err)
	assert.Nil(t, result)
	assert.NotContains(t, err.Error(), testDeviceCode)

	for _, expected := range tc.err {
		assert.ErrorIs(t, err, expected)
	}

	var server *ServerError

	if tc.status != 0 {
		require.ErrorAs(t, err, &server)
		assert.Equal(t, tc.status, server.StatusCode)
	}

	if tc.code != "" {
		require.ErrorAs(t, err, &server)
		assert.Equal(t, tc.code, server.Code)
		assert.Equal(t, EndpointToken, server.Endpoint)
	}
}

type scriptedKeys struct {
	keys  KeySource
	fails func(call int) bool
	mu    sync.Mutex
	calls int
}

func (s *scriptedKeys) Keys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.calls++; s.fails(s.calls) {
		return failingKeys{err: errDeviceKeys}.Keys(ctx, uri, fresh)
	}

	return s.keys.Keys(ctx, uri, fresh)
}
