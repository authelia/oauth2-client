// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGrantTokenSource(t *testing.T) {
	type outcome struct {
		lifetime time.Duration
		err      error
		change   func(*Result)
		none     bool
		panics   bool
		exits    bool
	}

	type step struct {
		advance  time.Duration
		expected string
		err      error
		calls    int
	}

	type testCase struct {
		name     string
		outcomes []outcome
		steps    []step
	}

	var (
		hour    = outcome{lifetime: time.Hour}
		failure = outcome{err: errGrant}
	)

	testCases := []testCase{
		{
			name:     "ShouldCallTheGrantAndReuseItsToken",
			outcomes: []outcome{hour},
			steps: []step{
				{expected: "access-1", calls: 1},
				{expected: "access-1", calls: 1},
				{advance: time.Hour - 11*time.Second, expected: "access-1", calls: 1},
			},
		},
		{
			name:     "ShouldRepeatTheGrantInsideTheMargin",
			outcomes: []outcome{hour, hour},
			steps: []step{
				{expected: "access-1", calls: 1},
				{advance: time.Hour - 10*time.Second, expected: "access-2", calls: 2},
				{expected: "access-2", calls: 2},
			},
		},
		{
			name:     "ShouldNotRepeatAnUnknownExpiry",
			outcomes: []outcome{{}},
			steps: []step{
				{expected: "access-1", calls: 1},
				{advance: 1000 * time.Hour, expected: "access-1", calls: 1},
			},
		},
		{
			name:     "ShouldWaitForExpiryAfterAFailure",
			outcomes: []outcome{hour, failure, failure, hour, hour},
			steps: []step{
				{expected: "access-1", calls: 1},
				{advance: time.Hour - 10*time.Second, expected: "access-1", calls: 2},
				{expected: "access-1", calls: 2},
				{advance: 10*time.Second - time.Nanosecond, expected: "access-1", calls: 2},
				{advance: time.Nanosecond, err: errGrant, calls: 3},
				{expected: "access-4", calls: 4},
				{advance: time.Hour - 10*time.Second, expected: "access-5", calls: 5},
			},
		},
		{
			name:     "ShouldCallAgainAfterAFailureWithAnExpiredToken",
			outcomes: []outcome{hour, failure, failure, hour},
			steps: []step{
				{expected: "access-1", calls: 1},
				{advance: time.Hour, err: errGrant, calls: 2},
				{err: errGrant, calls: 3},
				{expected: "access-4", calls: 4},
			},
		},
		{
			name:     "ShouldCallAgainAfterAFailureWithoutAToken",
			outcomes: []outcome{failure, failure, hour},
			steps: []step{
				{err: errGrant, calls: 1},
				{err: errGrant, calls: 2},
				{expected: "access-3", calls: 3},
			},
		},
	}

	run := func(t *testing.T, tc testCase) {
		var calls int

		clock := &movingClock{}
		client := newGrantSourceClient(t, clock.Now)

		source := client.GrantTokenSource(func(context.Context) (*Result, error) {
			if !assert.Less(t, calls, len(tc.outcomes), "an unexpected call") {
				return nil, errGrant
			}

			current := tc.outcomes[calls]
			calls++

			switch {
			case current.panics:
				panic(testSecret)
			case current.exits:
				runtime.Goexit()
			case current.none:
				return nil, nil
			}

			var expiry time.Time
			if current.lifetime != 0 {
				expiry = clock.Now().Add(current.lifetime)
			}

			result := grantedResult(client, fmt.Sprintf("access-%d", calls), expiry)
			if current.change != nil {
				current.change(result)
			}

			return result, current.err
		})

		for i, s := range tc.steps {
			clock.advance(s.advance)

			token, err := source.Token(t.Context())

			require.Equal(t, s.calls, calls, "step %d", i)

			if s.err != nil {
				require.ErrorIs(t, err, s.err, "step %d", i)
				assert.NotContains(t, err.Error(), testSecret)
				assert.Nil(t, token)

				continue
			}

			require.NoError(t, err, "step %d", i)
			assert.Equal(t, s.expected, token.AccessToken, "step %d", i)
		}
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) { run(t, tc) })
	}

	t.Run("ShouldSurviveAFailedGrant", func(t *testing.T) {
		testCases := []struct {
			name string

			outcome outcome
			err     error
		}{
			{name: "AnError", outcome: failure, err: errGrant},
			{name: "APanic", outcome: outcome{panics: true}, err: errFlightAborted},
			{name: "AGoexit", outcome: outcome{exits: true}, err: errFlightAborted},
			{name: "NoResult", outcome: outcome{none: true}, err: ErrResultInvalid},
			{name: "AResultOfAnotherVersion", outcome: outcome{change: func(r *Result) { r.Version = 99 }}, err: ErrResultInvalid},
			{name: "AResultOfAnotherIssuer", outcome: outcome{change: func(r *Result) { r.Issuer = "https://other.example" }}, err: ErrResultInvalid},
			{name: "AResultOfAnotherClient", outcome: outcome{change: func(r *Result) { r.ClientID = "other" }}, err: ErrResultInvalid},
			{name: "AResultWithoutAnAccessToken", outcome: outcome{change: func(r *Result) { r.Token.AccessToken = "" }}, err: ErrResultInvalid},
			{name: "AResultWithAnError", outcome: outcome{lifetime: time.Hour, err: errGrant}, err: errGrant},
		}

		for _, invalid := range testCases {
			for _, tc := range []testCase{
				{
					name:     "ShouldFailWithoutATokenFor" + invalid.name,
					outcomes: []outcome{invalid.outcome, invalid.outcome},
					steps:    []step{{err: invalid.err, calls: 1}, {err: invalid.err, calls: 2}},
				},
				{
					name:     "ShouldKeepTheTokenAfter" + invalid.name,
					outcomes: []outcome{hour, invalid.outcome, invalid.outcome},
					steps: []step{
						{expected: "access-1", calls: 1},
						{advance: time.Hour - time.Second, expected: "access-1", calls: 2},
						{expected: "access-1", calls: 2},
						{advance: time.Second, err: invalid.err, calls: 3},
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) { run(t, tc) })
			}
		}
	})
}

func TestGrantTokenSourceShouldRefuseNoGrant(t *testing.T) {
	source := newGrantSourceClient(t, nil).GrantTokenSource(nil)

	for range 2 {
		token, err := source.Token(t.Context())

		require.ErrorIs(t, err, ErrResultInvalid)
		assert.Nil(t, token)
	}
}

func TestGrantTokenSourceShouldCopy(t *testing.T) {
	client := newGrantSourceClient(t, nil)

	result := grantedResult(client, testAccessToken, time.Time{})
	result.Token.Scopes = []string{"api"}
	result.Token.Extra = map[string]any{"nested": map[string]any{"name": "value"}}
	expected := result.Token.clone()

	source := client.GrantTokenSource(func(context.Context) (*Result, error) { return result, nil })

	change := func(token *Token) {
		token.AccessToken = "changed"
		token.Scopes[0] = "changed"
		token.Extra["nested"].(map[string]any)["name"] = "changed"
	}

	first, err := source.Token(t.Context())
	require.NoError(t, err)
	assert.Equal(t, expected, first)

	change(first)
	change(&result.Token)

	for range 2 {
		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, expected, token)

		change(token)
	}
}

func TestGrantTokenSourceShouldShareOneCall(t *testing.T) {
	testCases := []struct {
		name string
		fail bool
	}{{name: "ShouldShareTheToken", fail: false}, {name: "ShouldShareTheFailure", fail: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls int

				client := newGrantSourceClient(t, nil)
				release := make(chan struct{})

				source := client.GrantTokenSource(func(context.Context) (*Result, error) {
					calls++

					<-release

					if tc.fail {
						return nil, errGrant
					}

					return grantedResult(client, testAccessToken, time.Now().Add(time.Hour)), nil
				})

				const callers = 20

				tokens := make(chan *Token, callers)

				for range callers {
					go func() {
						token, err := source.Token(t.Context())

						if tc.fail {
							assert.ErrorIs(t, err, errGrant)
						} else {
							assert.NoError(t, err)
						}

						tokens <- token
					}()
				}

				synctest.Wait()

				assert.Equal(t, "GrantTokenSource{none}", fmt.Sprint(source))

				close(release)

				seen := map[*Token]bool{}

				for range callers {
					seen[<-tokens] = true
				}

				assert.Equal(t, 1, calls)

				if !tc.fail {
					assert.Len(t, seen, callers, "each caller has its own copy")
				}
			})
		})
	}
}

func TestGrantTokenSourceShouldShareAFailureInsideTheMargin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int64

		client := newGrantSourceClient(t, nil)
		release := make(chan struct{})

		source := client.GrantTokenSource(func(context.Context) (*Result, error) {
			if calls.Add(1) == 1 {
				return grantedResult(client, testAccessToken, time.Now().Add(5*time.Second)), nil
			}

			<-release

			return nil, errGrant
		})

		_, err := source.Token(t.Context())
		require.NoError(t, err)

		const callers = 20

		tokens := make(chan *Token, 2*callers)

		start := func() {
			for range callers {
				go func() {
					token, err := source.Token(t.Context())
					assert.NoError(t, err)

					tokens <- token
				}()
			}

			synctest.Wait()
		}

		start()
		assert.Empty(t, tokens, "every caller waits for the grant")

		close(release)
		synctest.Wait()
		start()

		require.Len(t, tokens, 2*callers)

		for range 2 * callers {
			token := <-tokens
			require.NotNil(t, token)
			assert.Equal(t, testAccessToken, token.AccessToken)
		}

		assert.Equal(t, int64(2), calls.Load())
	})
}

func TestGrantTokenSourceShouldApplyItsOptions(t *testing.T) {
	client := newGrantSourceClient(t, nil)

	var applied int

	option := func(options *grantTokenSourceOptions) {
		assert.NotNil(t, options)

		applied++
	}

	client.GrantTokenSource(nil, option, option)

	assert.Equal(t, 2, applied)
}

func TestGrantTokenSourceShouldFinishTheGrantWhenACallerLeaves(t *testing.T) {
	testCases := []struct {
		name     string
		lifetime time.Duration
	}{{name: "ShouldLeaveWithoutAToken", lifetime: 0}, {name: "ShouldLeaveWithAToken", lifetime: time.Second}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls int

				client := newGrantSourceClient(t, nil)
				release := make(chan struct{})

				source := client.GrantTokenSource(func(ctx context.Context) (*Result, error) {
					if calls++; calls == 1 && tc.lifetime != 0 {
						return grantedResult(client, "access-first", time.Now().Add(tc.lifetime)), nil
					}

					deadline, ok := ctx.Deadline()
					assert.True(t, ok)
					assert.Equal(t, 30*time.Second, time.Until(deadline))

					<-release

					assert.NoError(t, ctx.Err())

					return grantedResult(client, testAccessToken, time.Now().Add(time.Hour)), nil
				})

				if tc.lifetime != 0 {
					_, err := source.Token(t.Context())
					require.NoError(t, err)
				}

				before := calls
				ctx, cancel := context.WithCancel(t.Context())
				left := make(chan error, 1)

				go func() {
					_, err := source.Token(ctx)
					left <- err
				}()

				synctest.Wait()
				cancel()

				require.ErrorIs(t, <-left, context.Canceled)

				close(release)
				synctest.Wait()

				token, err := source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, testAccessToken, token.AccessToken)
				assert.Equal(t, before+1, calls)
			})
		})
	}
}

func TestGrantTokenSourceShouldDropALateResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int64

		client := newGrantSourceClient(t, nil)
		release := make(chan struct{})

		source := client.GrantTokenSource(func(context.Context) (*Result, error) {
			n := calls.Add(1)

			lifetime := 5 * time.Second

			if n == 2 {
				<-release

				lifetime = time.Hour
			}

			return grantedResult(client, fmt.Sprintf("access-%d", n), time.Now().Add(lifetime)), nil
		})

		_, err := source.Token(t.Context())
		require.NoError(t, err)

		token, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Nil(t, token)

		close(release)
		synctest.Wait()

		token, err = source.Token(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "access-3", token.AccessToken)
	})
}

func TestGrantTokenSourceShouldTreatAPassedTimeLimitAsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int64

		clock := &movingClock{}
		client := newGrantSourceClient(t, clock.Now)

		release := make(chan struct{})
		defer close(release)

		source := client.GrantTokenSource(func(context.Context) (*Result, error) {
			if calls.Add(1) > 1 {
				<-release
			}

			return grantedResult(client, "access-first", testNow.Add(time.Second)), nil
		})

		for range 3 {
			token, err := source.Token(t.Context())

			require.NoError(t, err)
			assert.Equal(t, "access-first", token.AccessToken)
		}

		assert.Equal(t, int64(2), calls.Load())

		clock.advance(time.Second)

		token, err := source.Token(t.Context())

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Nil(t, token)
		assert.Equal(t, int64(3), calls.Load())
	})
}

func TestGrantTokenSourceShouldBeRedacted(t *testing.T) {
	client := newGrantSourceClient(t, nil)

	source := client.GrantTokenSource(func(context.Context) (*Result, error) {
		result := grantedResult(client, testAccessToken, time.Time{})
		result.Token.RefreshToken = testRefresh
		result.Token.Extra = map[string]any{"custom": testSecret}

		return result, nil
	})

	write := func() string {
		output := &bytes.Buffer{}

		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
			_, _ = fmt.Fprintf(output, verb+"\n", source)
		}

		_, ok := source.(slog.LogValuer)
		require.True(t, ok)

		slog.New(slog.NewJSONHandler(output, nil)).Info("source", "source", source)

		for _, secret := range []string{testAccessToken, testRefresh, testSecret} {
			assert.NotContains(t, output.String(), secret)
			assert.NotContains(t, output.String(), fmt.Sprintf("%x", secret))
		}

		return output.String()
	}

	assert.Contains(t, write(), "GrantTokenSource{none}")

	_, err := source.Token(t.Context())
	require.NoError(t, err)

	assert.Contains(t, write(), "GrantTokenSource{Token{type: Bearer")
}

func TestGrantTokenSourceShouldAuthorizeRequests(t *testing.T) {
	test := newCallbackTest(t, nil)
	test.respond(http.StatusOK, map[string]any{paramAccessToken: testAccessToken, paramTokenType: tokenTypeBearer, paramExpiresIn: 3600})

	test.provider.handle("/resource", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get(headerAuthorization))
	})

	source := test.client.GrantTokenSource(func(ctx context.Context) (*Result, error) {
		return test.client.ClientCredentials(ctx, WithScopes("api"))
	})

	client := NewHTTPClient(source, WithBaseHTTPClient(test.provider.Client()))

	for range 2 {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, test.provider.URL+"/resource", nil)
		require.NoError(t, err)

		response, err := client.Do(request)
		require.NoError(t, err)

		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())

		assert.Equal(t, "Bearer "+testAccessToken, string(body))
	}

	assert.Len(t, test.token.requests, 1)
}

func newGrantSourceClient(t *testing.T, clock func() time.Time) *Client {
	t.Helper()

	client, err := NewClient(Config{
		Issuer:    "https://issuer.example",
		ClientID:  "client",
		Auth:      NoClientSecret(),
		Discovery: DiscoveryDisabled,
		Metadata:  Metadata{TokenEndpoint: "https://issuer.example/token"},
		Clock:     clock,
	})
	require.NoError(t, err)

	return client
}

func grantedResult(client *Client, accessToken string, expiry time.Time) *Result {
	result := client.ResultFromRefreshToken("", WithResultScopes("api"))
	result.Token.AccessToken = accessToken
	result.Token.TokenType = tokenTypeBearer
	result.Token.Expiry = expiry

	return result
}
