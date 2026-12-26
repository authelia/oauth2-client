// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenSource(t *testing.T) {
	testCases := []struct {
		name      string
		change    func(*Result)
		opts      []TokenSourceOption
		fail      bool
		refreshes int
		expected  string
		err       error
	}{
		{name: "ShouldReturnAValidToken", expected: testAccessToken},
		{
			name:     "ShouldNotRefreshOutsideTheMargin",
			change:   func(r *Result) { r.Token.Expiry = testNow.Add(11 * time.Second) },
			expected: testAccessToken,
		},
		{
			name:      "ShouldRefreshInsideTheMargin",
			change:    func(r *Result) { r.Token.Expiry = testNow.Add(10 * time.Second) },
			refreshes: 1,
			expected:  testNewAccessToken,
		},
		{
			name:      "ShouldUseTheMarginOfTheOption",
			change:    func(r *Result) { r.Token.Expiry = testNow.Add(30 * time.Second) },
			opts:      []TokenSourceOption{WithRefreshMargin(time.Minute)},
			refreshes: 1,
			expected:  testNewAccessToken,
		},
		{
			name:     "ShouldAllowNoMargin",
			change:   func(r *Result) { r.Token.Expiry = testNow.Add(time.Second) },
			opts:     []TokenSourceOption{WithRefreshMargin(0)},
			expected: testAccessToken,
		},
		{
			name:      "ShouldTreatANegativeMarginAsNone",
			change:    func(r *Result) { r.Token.Expiry = testNow },
			opts:      []TokenSourceOption{WithRefreshMargin(-time.Hour)},
			refreshes: 1,
			expected:  testNewAccessToken,
		},
		{
			name:     "ShouldNotRefreshAnUnknownExpiry",
			change:   func(r *Result) { r.Token.Expiry = time.Time{} },
			expected: testAccessToken,
		},
		{
			name:      "ShouldRefreshAnEmptyAccessToken",
			change:    func(r *Result) { r.Token.Expiry, r.Token.AccessToken = time.Time{}, "" },
			refreshes: 1,
			expected:  testNewAccessToken,
		},
		{
			name:   "ShouldFailWhenExpiredWithoutARefreshToken",
			change: func(r *Result) { r.Token.Expiry, r.Token.RefreshToken = testNow.Add(-time.Second), "" },
			err:    ErrRefreshTokenMissing,
		},
		{
			name:     "ShouldReturnAnUnexpiredTokenWithoutARefreshToken",
			change:   func(r *Result) { r.Token.Expiry, r.Token.RefreshToken = testNow.Add(time.Second), "" },
			expected: testAccessToken,
		},
		{
			name:      "ShouldReturnAnUnexpiredTokenWhenTheRefreshFails",
			change:    func(r *Result) { r.Token.Expiry = testNow.Add(time.Second) },
			fail:      true,
			refreshes: 1,
			expected:  testAccessToken,
		},
		{
			name:      "ShouldFailWhenTheRefreshOfAnExpiredTokenFails",
			change:    func(r *Result) { r.Token.Expiry = testNow },
			fail:      true,
			refreshes: 1,
			err:       &ServerError{},
		},
		{
			name:      "ShouldNotReturnAnEmptyAccessTokenWhenTheRefreshFails",
			change:    func(r *Result) { r.Token.Expiry, r.Token.AccessToken = time.Time{}, "" },
			fail:      true,
			refreshes: 1,
			err:       &ServerError{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newSourceTest(t)

			if tc.fail {
				test.token.responses = []http.HandlerFunc{respondInvalidGrant}
			}

			result := storedResult(test.client, testNow.Add(time.Hour))
			if tc.change != nil {
				tc.change(result)
			}

			token, err := test.client.TokenSource(result, tc.opts...).Token(t.Context())

			assert.Equal(t, tc.refreshes, test.refreshes())

			var serverError *ServerError

			switch {
			case tc.err == nil:
				require.NoError(t, err)
				assert.Equal(t, tc.expected, token.AccessToken)
			case errors.As(tc.err, &serverError):
				require.ErrorAs(t, err, &serverError)
				assert.Nil(t, token)
			default:
				require.ErrorIs(t, err, tc.err)
				assert.Nil(t, token)
			}
		})
	}
}

func TestTokenSourceShouldReturnANewTokenInsideTheMargin(t *testing.T) {
	test := newSourceTest(t)
	test.respond(http.StatusOK, map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer, paramExpiresIn: 5})

	token, err := test.client.TokenSource(storedResult(test.client, testNow)).Token(t.Context())

	require.NoError(t, err)
	assert.Equal(t, testNewAccessToken, token.AccessToken)
	assert.Equal(t, 1, test.refreshes())
}

func TestTokenSourceShouldRefuseNoResult(t *testing.T) {
	test := newSourceTest(t)

	var missing *RefreshingTokenSource

	testCases := []struct {
		name   string
		source *RefreshingTokenSource
	}{
		{name: "ShouldRefuseANilResult", source: test.client.TokenSource(nil)},
		{name: "ShouldRefuseAZeroSource", source: &RefreshingTokenSource{}},
		{name: "ShouldRefuseANilTokenSource", source: missing},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := tc.source.Token(t.Context())

			require.ErrorIs(t, err, ErrResultInvalid)
			assert.Nil(t, token)
			assert.Nil(t, tc.source.Result())
		})
	}

	assert.Zero(t, test.refreshes())
}

func TestTokenSourceShouldCopy(t *testing.T) {
	test := newSourceTest(t)

	authTime := testNow.Unix()
	result := storedResult(test.client, testNow.Add(time.Hour))
	result.Token.Scopes = []string{"api"}
	result.Token.Extra = map[string]any{"nested": map[string]any{"name": "value"}}
	result.GrantedScopes = []string{"api"}
	result.Resources = []string{testResourceA}
	result.AuthTime = &authTime
	result.IDToken = &IDToken{Raw: "raw", Claims: Claims{ClaimSubject: "subject", ClaimAMR: []any{"pwd"}}}
	before := snapshot(t, result)

	source := test.client.TokenSource(result)

	change := func(token *Token) {
		token.Scopes[0] = "changed"
		token.Extra["nested"].(map[string]any)["name"] = "changed"
	}

	change(&result.Token)
	scramble(result)
	assert.Equal(t, before, snapshot(t, source.Result()), "the result which was given")

	token, err := source.Token(t.Context())
	require.NoError(t, err)
	change(token)
	assert.Equal(t, before, snapshot(t, source.Result()), "the token which was returned")

	returned := source.Result()
	change(&returned.Token)
	scramble(returned)
	assert.Equal(t, before, snapshot(t, source.Result()), "the result which was returned")
}

func TestTokenSourceShouldShareOneRefresh(t *testing.T) {
	test := newSourceTest(t)
	received, release := test.blockRefresh()
	source := test.client.TokenSource(storedResult(test.client, testNow))

	const callers = 20

	waiting := make(chan struct{}, callers)
	tokens := make(chan *Token, callers)

	for range callers {
		ctx := &waitingContext{Context: t.Context(), waiting: waiting}

		go func() {
			token, err := source.Token(ctx)
			assert.NoError(t, err)

			tokens <- token
		}()
	}

	for range callers {
		<-waiting
	}

	<-received
	close(release)

	seen := map[*Token]bool{}

	for range callers {
		token := <-tokens

		require.NotNil(t, token)
		assert.Equal(t, testNewAccessToken, token.AccessToken)

		seen[token] = true
	}

	assert.Len(t, seen, callers, "each caller has its own copy")
	assert.Equal(t, 1, test.refreshes())
}

func TestTokenSourceShouldFinishRefreshWhenCancelled(t *testing.T) {
	test := newSourceTest(t)
	received, release := test.blockRefresh()
	saved := make(chan *Result, 2)

	source := test.client.TokenSource(storedResult(test.client, testNow), OnRefresh(func(ctx context.Context, result *Result) error {
		saved <- result

		return ctx.Err()
	}))

	ctx, cancel := context.WithCancel(t.Context())
	cancelled := make(chan error, 1)

	go func() {
		_, err := source.Token(ctx)
		cancelled <- err
	}()

	<-received
	cancel()

	require.ErrorIs(t, <-cancelled, context.Canceled)

	close(release)

	assert.Equal(t, testNewRefresh, (<-saved).Token.RefreshToken)

	token, err := source.Token(t.Context())

	require.NoError(t, err)
	assert.Equal(t, testNewAccessToken, token.AccessToken)
	assert.Equal(t, 1, test.refreshes())
	assert.Empty(t, saved)
}

func TestTokenSourceOnRefreshFailure(t *testing.T) {
	test := newSourceTest(t)

	var saved []string

	failures := 2

	source := test.client.TokenSource(storedResult(test.client, testNow), OnRefresh(func(_ context.Context, result *Result) error {
		saved = append(saved, result.Token.RefreshToken)

		result.Token.AccessToken, result.Token.RefreshToken = "changed", "changed"

		if failures > 0 {
			failures--

			return errSave
		}

		return nil
	}))

	for range 2 {
		token, err := source.Token(t.Context())

		require.ErrorIs(t, err, errSave)
		assert.Nil(t, token)
		assert.Equal(t, testNewRefresh, source.Result().Token.RefreshToken, "the unsaved result is the newest")
		assert.NotContains(t, err.Error(), testNewAccessToken)
		assert.NotContains(t, err.Error(), testNewRefresh)
	}

	for range 2 {
		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, testNewAccessToken, token.AccessToken)
	}

	assert.Equal(t, []string{testNewRefresh, testNewRefresh, testNewRefresh}, saved)
	assert.Equal(t, 1, test.refreshes())
}

func TestTokenSourceShouldSaveBeforeRefreshingAgain(t *testing.T) {
	test := newSourceTest(t)
	test.respond(http.StatusOK, map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer, paramRefreshToken: testNewRefresh, paramExpiresIn: 5})

	var saved []int

	fail := true

	source := test.client.TokenSource(storedResult(test.client, testNow), OnRefresh(func(context.Context, *Result) error {
		saved = append(saved, test.refreshes())

		if fail {
			return errSave
		}

		return nil
	}))

	_, err := source.Token(t.Context())
	require.ErrorIs(t, err, errSave)

	fail = false

	_, err = source.Token(t.Context())
	require.NoError(t, err)

	assert.Equal(t, []int{1, 1, 2}, saved)
}

func TestStaticTokenSource(t *testing.T) {
	t.Run("ShouldCopyTheToken", func(t *testing.T) {
		given := &Token{AccessToken: testAccessToken, Scopes: []string{"api"}, Expiry: testNow.Add(-time.Hour)}
		source := StaticTokenSource(given)

		given.AccessToken, given.Scopes[0] = "changed", "changed"

		for range 2 {
			token, err := source.Token(t.Context())

			require.NoError(t, err)
			assert.Equal(t, &Token{AccessToken: testAccessToken, Scopes: []string{"api"}, Expiry: testNow.Add(-time.Hour)}, token)

			token.AccessToken, token.Scopes[0] = "changed", "changed"
		}
	})

	testCases := []struct {
		name string
		have *Token
	}{
		{name: "ShouldRefuseANilToken", have: nil},
		{name: "ShouldRefuseAnEmptyToken", have: &Token{RefreshToken: testRefresh}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := StaticTokenSource(tc.have).Token(t.Context())

			require.ErrorIs(t, err, ErrResultInvalid)
			assert.Nil(t, token)
		})
	}
}

func TestTokenSourceShouldBeRedacted(t *testing.T) {
	test := newSourceTest(t)
	result := storedResult(test.client, testNow)
	result.Token.Extra = map[string]any{"custom": testSecret}

	testCases := []struct {
		name     string
		source   TokenSource
		expected string
	}{
		{name: "ShouldRedactARefreshingSource", source: test.client.TokenSource(result), expected: "RefreshingTokenSource{Result{issuer: " + test.provider.URL},
		{name: "ShouldRedactARefreshingSourceOfNone", source: test.client.TokenSource(nil), expected: "RefreshingTokenSource{none}"},
		{name: "ShouldRedactAStaticSource", source: StaticTokenSource(&result.Token), expected: "StaticTokenSource{Token{type: Bearer"},
		{name: "ShouldRedactAStaticSourceOfNone", source: StaticTokenSource(nil), expected: "StaticTokenSource{none}"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			source := tc.source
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

			assert.Contains(t, output.String(), tc.expected)
		})
	}
}

func TestTokenSourceShouldLimitEachStep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			remaining []time.Duration
			fail      = true
		)

		record := func(ctx context.Context) {
			deadline, ok := ctx.Deadline()
			assert.True(t, ok)

			remaining = append(remaining, time.Until(deadline))

			time.Sleep(29 * time.Second)
			assert.NoError(t, ctx.Err())
		}

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			response, err := tokens(req, n)

			switch n {
			case 1:
				response.Body = io.NopCloser(strings.NewReader(`{"access_token":"access-1","token_type":"Bearer","refresh_token":"refresh-1","expires_in":1}`))
			case 2:
				record(req.Context())
			}

			return response, err
		}, 0, OnRefresh(func(ctx context.Context, _ *Result) error {
			if fail {
				return errSave
			}

			record(ctx)

			return nil
		}))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, errSave)

		fail = false

		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, "access-2", token.AccessToken)
		assert.Equal(t, []time.Duration{30 * time.Second, 30 * time.Second, 30 * time.Second}, remaining)
	})
}

func TestTokenSourceShouldNotStartARefreshWithoutItsFullTime(t *testing.T) {
	testCases := []struct {
		name     string
		slow     time.Duration
		lifetime int
		sent     bool
		expected string
		err      error
	}{
		{name: "ShouldSendWithExactlyItsTime", slow: 70 * time.Second, lifetime: 1, sent: true, expected: "access-2"},
		{name: "ShouldFailForAnExpiredToken", slow: 70*time.Second + time.Nanosecond, lifetime: 1, err: context.DeadlineExceeded},
		{name: "ShouldReturnAnUnexpiredToken", slow: 80 * time.Second, lifetime: 3600, expected: "access-1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					sent  []string
					saves int
				)

				source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
					assert.NoError(t, req.ParseForm())
					sent = append(sent, req.PostForm.Get(paramRefreshToken))

					response, err := tokens(req, n)
					if n == 1 {
						response.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(
							`{"access_token":"access-1","token_type":"Bearer","refresh_token":"refresh-1","expires_in":%d}`, tc.lifetime)))
					}

					return response, err
				}, 0, WithRefreshMargin(2*time.Hour), OnRefresh(func(context.Context, *Result) error {
					switch saves++; saves {
					case 1:
						return errSave
					case 2:
						time.Sleep(tc.slow)
					}

					return nil
				}))

				_, err := source.Token(t.Context())
				require.ErrorIs(t, err, errSave)

				token, err := source.Token(t.Context())

				if tc.err != nil {
					require.ErrorIs(t, err, tc.err)
					assert.Nil(t, token)
				} else {
					require.NoError(t, err)
					assert.Equal(t, tc.expected, token.AccessToken)
				}

				if tc.sent {
					assert.Equal(t, []string{testRefresh, "refresh-1"}, sent)

					return
				}

				assert.Equal(t, []string{testRefresh}, sent)

				token, err = source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, "access-2", token.AccessToken)
				assert.Equal(t, []string{testRefresh, "refresh-1"}, sent)
				assert.Equal(t, 3, saves)
			})
		})
	}
}

func TestTokenSourceShouldKeepAResultWhichIsNotSavedInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var saves int

		source := bubbleSource(t, tokens, 0, OnRefresh(func(ctx context.Context, _ *Result) error {
			if saves++; saves == 1 {
				<-ctx.Done()

				return ctx.Err()
			}

			return nil
		}))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, "access-1", token.AccessToken)
		assert.Equal(t, 2, saves)
	})
}

func TestTokenSourceShouldKeepAResultWhenSavingPanics(t *testing.T) {
	var saves int

	test := newSourceTest(t)
	source := test.client.TokenSource(storedResult(test.client, testNow.Add(time.Second)), OnRefresh(func(context.Context, *Result) error {
		if saves++; saves == 1 {
			panic(testSecret)
		}

		return nil
	}))

	token, err := source.Token(t.Context())

	require.ErrorIs(t, err, errFlightAborted)
	assert.NotContains(t, err.Error(), testSecret)
	assert.Nil(t, token)

	token, err = source.Token(t.Context())

	require.NoError(t, err)
	assert.Equal(t, testNewAccessToken, token.AccessToken)
	assert.Equal(t, 2, saves)
	assert.Equal(t, 1, test.refreshes())
}

func TestTokenSourceShouldKeepALateRefresh(t *testing.T) {
	testCases := []struct {
		name string
		save bool
	}{{name: "ShouldSaveItInTheNextCall", save: true}, {name: "ShouldNeedNoSaveWithoutOnRefresh", save: false}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					saved []string
					opts  []TokenSourceOption
				)

				if tc.save {
					opts = append(opts, OnRefresh(func(_ context.Context, result *Result) error {
						saved = append(saved, result.Token.RefreshToken)

						return nil
					}))
				}

				release := make(chan struct{})

				source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
					<-release

					return tokens(req, n)
				}, 0, opts...)

				_, err := source.Token(t.Context())
				require.ErrorIs(t, err, context.DeadlineExceeded)

				close(release)
				synctest.Wait()

				assert.Empty(t, saved, "the call which has ended does not save")
				assert.Equal(t, "refresh-1", source.Result().Token.RefreshToken)

				token, err := source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, "access-1", token.AccessToken)

				if tc.save {
					assert.Equal(t, []string{"refresh-1"}, saved)
				}
			})
		})
	}
}

func TestTokenSourceShouldDropALateRefreshOfAnOlderResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				<-release
			}

			return tokens(req, n)
		}, 0)

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		token, err := source.Token(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "access-2", token.AccessToken)

		close(release)
		synctest.Wait()

		assert.Equal(t, "refresh-2", source.Result().Token.RefreshToken)
	})
}

func TestTokenSourceShouldUseALateRefreshWhichArrivesDuringAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var saved []string

		first, second := make(chan struct{}), make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				<-first
			} else {
				<-second
			}

			return tokens(req, n)
		}, 0, OnRefresh(func(_ context.Context, result *Result) error {
			saved = append(saved, result.Token.RefreshToken)

			return nil
		}))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		returned := make(chan *Token, 1)

		go func() {
			token, err := source.Token(t.Context())
			assert.NoError(t, err)

			returned <- token
		}()

		synctest.Wait()
		close(first)
		synctest.Wait()
		close(second)

		assert.Equal(t, "access-1", (<-returned).AccessToken)
		assert.Equal(t, []string{"refresh-1"}, saved)
		assert.Equal(t, "refresh-1", source.Result().Token.RefreshToken)
	})
}

func TestTokenSourceShouldNotRefreshAfterItsCallHasEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			requests atomic.Int64
			saves    int
		)

		release := make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			requests.Store(n)

			response, err := tokens(req, n)
			response.Body = io.NopCloser(strings.NewReader(`{"access_token":"access-1","token_type":"Bearer","expires_in":1}`))

			return response, err
		}, 0, OnRefresh(func(context.Context, *Result) error {
			switch saves++; saves {
			case 1:
				return errSave
			case 2:
				<-release
			}

			return nil
		}))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, errSave)

		_, err = source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		close(release)
		synctest.Wait()

		assert.Equal(t, int64(1), requests.Load())
	})
}

func TestTokenSourceShouldReturnAnUnexpiredTokenWhenTheCallEnds(t *testing.T) {
	testCases := []struct {
		name string

		lifetime time.Duration
		expected string
	}{
		{name: "ShouldReturnAnUnexpiredToken", lifetime: time.Hour, expected: testAccessToken},
		{name: "ShouldFailForAnExpiredToken", lifetime: time.Minute},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var requests atomic.Int64

				release := make(chan struct{})
				defer close(release)

				source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
					requests.Store(n)

					<-release

					return tokens(req, n)
				}, tc.lifetime, WithRefreshMargin(2*time.Hour))

				token, err := source.Token(t.Context())

				if tc.expected == "" {
					require.ErrorIs(t, err, context.DeadlineExceeded)
					assert.Nil(t, token)

					return
				}

				require.NoError(t, err)
				assert.Equal(t, tc.expected, token.AccessToken)

				token, err = source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, tc.expected, token.AccessToken)
				assert.Equal(t, int64(1), requests.Load())
			})
		})
	}
}

func TestTokenSourceShouldReturnALateTokenOfUnknownExpiryWhenTheCallEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := make(chan struct{}), make(chan struct{})
		defer close(second)

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			if n == 1 {
				<-first
			} else {
				<-second
			}

			response, err := tokens(req, n)
			response.Body = io.NopCloser(strings.NewReader(`{"access_token":"access-late","token_type":"Bearer"}`))

			return response, err
		}, 0)

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		returned := make(chan *Token, 1)

		go func() {
			token, err := source.Token(t.Context())
			assert.NoError(t, err)

			returned <- token
		}()

		synctest.Wait()
		close(first)

		token := <-returned

		require.NotNil(t, token)
		assert.Equal(t, "access-late", token.AccessToken)
	})
}

func TestTokenSourceShouldWaitForExpiryAfterAFailedRefresh(t *testing.T) {
	testCases := []struct {
		name    string
		respond func(refreshTest, *Result) http.HandlerFunc
		err     error
	}{
		{
			name: "ShouldWaitAfterAServerError",
			respond: func(refreshTest, *Result) http.HandlerFunc {
				return serveJSON(http.StatusServiceUnavailable, map[string]any{paramError: errorTemporarilyUnavailable})
			},
		},
		{
			name: "ShouldWaitAfterAnInvalidIDToken",
			respond: func(r refreshTest, result *Result) http.HandlerFunc {
				return serveJSON(http.StatusOK, r.refreshed(t, result, map[string]any{paramIDToken: r.idToken(t, result, map[string]any{claimExpiry: testNow.Unix() - 3600})}))
			},
			err: ErrClaimInvalid,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			source, clock, requests := failingSource(t, tc.respond)

			for range 3 {
				token, err := source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, testAccessToken, token.AccessToken)
			}

			assert.Equal(t, 1, requests())

			clock.advance(5 * time.Second)

			for n := range 2 {
				token, err := source.Token(t.Context())

				require.Error(t, err)
				assert.Nil(t, token)
				assert.Equal(t, n+2, requests())

				if tc.err != nil {
					assert.ErrorIs(t, err, tc.err)
				}
			}
		})
	}
}

func TestTokenSourceShouldEndWhenTheAuthenticationChanges(t *testing.T) {
	testCases := []struct {
		name    string
		changes map[string]any
		unmet   bool
	}{
		{name: "ShouldEndForAnotherIssuer", changes: map[string]any{claimIssuer: "https://other.example"}},
		{name: "ShouldEndForAnotherSubject", changes: map[string]any{ClaimSubject: "other"}},
		{name: "ShouldEndForAnotherAudience", changes: map[string]any{claimAudience: "other"}},
		{name: "ShouldEndForAnotherAuthTime", changes: map[string]any{ClaimAuthTime: testNow.Unix() - 1}},
		{name: "ShouldEndForAnotherNonce", changes: map[string]any{claimNonce: "other"}},
		{name: "ShouldEndForAnUnmetACR", changes: map[string]any{ClaimACR: "tin"}, unmet: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &movingClock{}
			test := newRefreshTest(t, func(c *Config) { c.Clock = clock.Now })
			result := test.signIn(t, map[string]any{ClaimACR: "gold"}, WithRequiredACR("gold"))
			result.Token.Expiry = testNow.Add(5 * time.Second)
			test.respond(http.StatusOK, test.refreshed(t, result, map[string]any{paramIDToken: test.idToken(t, result, tc.changes)}))

			source := test.client.TokenSource(result)

			for range 3 {
				token, err := source.Token(t.Context())

				require.ErrorIs(t, err, ErrAuthenticationChanged)
				require.ErrorIs(t, err, ErrClaimInvalid)
				assert.Equal(t, tc.unmet, errors.Is(err, ErrACRUnmet))
				assert.Nil(t, token)

				clock.advance(5 * time.Second)
			}

			assert.Equal(t, 1, sourceTest(test).refreshes())
		})
	}
}

func TestTokenSourceShouldEndWhenARequirementIsUnmet(t *testing.T) {
	testCases := []struct {
		name    string
		respond func(refreshTest, *Result) http.HandlerFunc
	}{
		{name: "ShouldEndWithoutAnIDToken", respond: func(r refreshTest, result *Result) http.HandlerFunc {
			return serveJSON(http.StatusOK, r.refreshed(t, result, map[string]any{paramIDToken: nil}))
		}},
		{name: "ShouldEndForAnotherACR", respond: func(r refreshTest, result *Result) http.HandlerFunc {
			return serveJSON(http.StatusOK, r.refreshed(t, result, map[string]any{paramIDToken: r.idToken(t, result, map[string]any{ClaimACR: "tin"})}))
		}},
		{name: "ShouldEndWhenTheServerSaysSo", respond: func(refreshTest, *Result) http.HandlerFunc {
			return serveJSON(http.StatusBadRequest, map[string]any{paramError: errorUnmetAuthenticationRequirements})
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newRefreshTest(t, nil)
			result := test.client.ResultFromRefreshToken(testRefresh, WithResultRequiredACR("gold"))
			result.Token.AccessToken, result.Token.TokenType = testAccessToken, tokenTypeBearer
			result.Token.Expiry = testNow.Add(5 * time.Second)

			test.token.mu.Lock()
			test.token.responses = []http.HandlerFunc{tc.respond(test, result)}
			test.token.mu.Unlock()

			source := test.client.TokenSource(result)

			for range 3 {
				token, err := source.Token(t.Context())

				require.ErrorIs(t, err, ErrAuthenticationUnmet)
				assert.Nil(t, token)
			}

			assert.Equal(t, 1, sourceTest(test).refreshes())
		})
	}
}

func TestTokenSourceShouldNeverSendARejectedTokenAgain(t *testing.T) {
	rejected := func(refreshTest, *Result) http.HandlerFunc { return respondInvalidGrant }

	assertRejected := func(t *testing.T, source TokenSource) {
		t.Helper()

		token, err := source.Token(t.Context())

		var serverError *ServerError

		require.ErrorAs(t, err, &serverError)
		assert.Equal(t, errorInvalidGrant, serverError.Code)
		assert.Nil(t, token)
	}

	t.Run("ShouldReturnTheTokenUntilItExpires", func(t *testing.T) {
		source, clock, requests := failingSource(t, rejected)

		for range 3 {
			token, err := source.Token(t.Context())

			require.NoError(t, err)
			assert.Equal(t, testAccessToken, token.AccessToken)
		}

		clock.advance(5 * time.Second)

		for range 3 {
			assertRejected(t, source)
		}

		assert.Equal(t, 1, requests())
	})

	t.Run("ShouldRememberWithoutAnAccessToken", func(t *testing.T) {
		test := newSourceTest(t)
		test.token.responses = []http.HandlerFunc{respondInvalidGrant}
		source := test.client.TokenSource(test.client.ResultFromRefreshToken(testRefresh, WithResultScopes("api")))

		for range 3 {
			assertRejected(t, source)
		}

		assert.Equal(t, 1, test.refreshes())
	})
}

func TestTokenSourceShouldWaitForExpiryAfterATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int64

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			requests.Store(n)

			<-req.Context().Done()

			return nil, req.Context().Err()
		}, time.Minute, WithRefreshMargin(time.Hour))

		for range 3 {
			token, err := source.Token(t.Context())

			require.NoError(t, err)
			assert.Equal(t, testAccessToken, token.AccessToken)
		}

		assert.Equal(t, int64(1), requests.Load())

		time.Sleep(time.Minute)

		for n := range int64(2) {
			_, err := source.Token(t.Context())

			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, n+2, requests.Load())
		}
	})
}

func TestTokenSourceShouldForgetAFailureOfAnOlderResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int64

		release := make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			requests.Store(n)

			if n == 1 {
				<-release
			}

			return tokens(req, n)
		}, time.Hour, WithRefreshMargin(2*time.Hour))

		for range 2 {
			token, err := source.Token(t.Context())

			require.NoError(t, err)
			assert.Equal(t, testAccessToken, token.AccessToken)
		}

		close(release)
		synctest.Wait()

		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, "access-2", token.AccessToken)
		assert.Equal(t, int64(2), requests.Load())
	})
}

func TestTokenSourceShouldForgetARejectionOfAnOlderResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int64

		release := make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			requests.Store(n)

			if n == 1 {
				<-release

				return tokens(req, n)
			}

			response, err := tokens(req, n)
			response.StatusCode = http.StatusBadRequest
			response.Body = io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))

			return response, err
		}, 0, WithRefreshMargin(2*time.Hour))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		var serverError *ServerError

		_, err = source.Token(t.Context())
		require.ErrorAs(t, err, &serverError)

		close(release)
		synctest.Wait()

		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, "access-1", token.AccessToken)
		assert.Equal(t, int64(3), requests.Load())
	})
}

func TestTokenSourceShouldIgnoreALateRejectionOfAnOlderResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int64

		release := make(chan struct{})

		source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
			requests.Store(n)

			response, err := tokens(req, n)

			if n == 1 {
				<-release

				response.StatusCode = http.StatusBadRequest
				response.Body = io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))
			}

			return response, err
		}, 0, WithRefreshMargin(2*time.Hour))

		_, err := source.Token(t.Context())
		require.ErrorIs(t, err, context.DeadlineExceeded)

		_, err = source.Token(t.Context())
		require.NoError(t, err)

		close(release)
		synctest.Wait()

		time.Sleep(2 * time.Hour)

		token, err := source.Token(t.Context())

		require.NoError(t, err)
		assert.Equal(t, "access-3", token.AccessToken)
		assert.Equal(t, int64(3), requests.Load())
	})
}

func TestTokenSourceShouldUseALateRefreshWhenAnotherFails(t *testing.T) {
	testCases := []struct {
		name string
		fail bool
	}{{name: "ShouldSaveItFirst", fail: false}, {name: "ShouldReportThatItCannotBeSaved", fail: true}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var saved []string

				first, second := make(chan struct{}), make(chan struct{})

				source := bubbleSource(t, func(req *http.Request, n int64) (*http.Response, error) {
					if n == 1 {
						<-first

						return tokens(req, n)
					}

					<-second

					return nil, errors.New("the connection was reset")
				}, 0, OnRefresh(func(_ context.Context, result *Result) error {
					saved = append(saved, result.Token.RefreshToken)

					if tc.fail {
						return errSave
					}

					return nil
				}))

				_, err := source.Token(t.Context())
				require.ErrorIs(t, err, context.DeadlineExceeded)

				returned := make(chan struct{})

				go func() {
					defer close(returned)

					token, err := source.Token(t.Context())

					if tc.fail {
						assert.ErrorIs(t, err, errSave)
						assert.Nil(t, token)

						return
					}

					if assert.NoError(t, err) {
						assert.Equal(t, "access-1", token.AccessToken)
					}
				}()

				synctest.Wait()
				close(first)
				synctest.Wait()
				close(second)
				<-returned

				assert.Equal(t, []string{"refresh-1"}, saved)
			})
		})
	}
}

func TestTokenSourceShouldNotRecordARequestAgainstANewerResult(t *testing.T) {
	testCases := []struct {
		name    string
		reading int64
	}{{name: "ShouldNoticeItAfterReadingTheResult", reading: 2}, {name: "ShouldNoticeItBeforeSending", reading: 3}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var (
					mu       sync.Mutex
					sent     []string
					requests atomic.Int64
					until    atomic.Int64
				)

				release := make(chan struct{})

				client, err := NewClient(Config{
					Issuer:    "https://issuer.example",
					ClientID:  "client",
					Auth:      NoClientSecret(),
					Discovery: DiscoveryDisabled,
					Metadata:  Metadata{TokenEndpoint: "https://issuer.example/token"},
					Clock: func() time.Time {
						if until.Add(-1) == 0 {
							close(release)
							synctest.Wait()
						}

						return time.Now()
					},
					HTTPClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
						assert.NoError(t, req.ParseForm())

						mu.Lock()

						sent = append(sent, req.PostForm.Get(paramRefreshToken))

						mu.Unlock()

						n := requests.Add(1)
						if n == 1 {
							<-release
						}

						return tokens(req, n)
					})},
				})
				require.NoError(t, err)

				source := client.TokenSource(storedResult(client, time.Now()), WithRefreshMargin(2*time.Hour))

				_, err = source.Token(t.Context())
				require.ErrorIs(t, err, context.DeadlineExceeded)

				until.Store(tc.reading)

				token, err := source.Token(t.Context())

				require.NoError(t, err)
				assert.Equal(t, "access-2", token.AccessToken)
				assert.Equal(t, []string{testRefresh, "refresh-1"}, sent, "the superseded token is sent once")
				assert.Equal(t, "refresh-2", source.Result().Token.RefreshToken)
			})
		})
	}
}

func TestTokenSourceShouldRefuseAResultOfAnotherClient(t *testing.T) {
	testCases := []struct {
		name   string
		change func(*Result)
	}{
		{name: "ShouldRefuseAnotherVersion", change: func(r *Result) { r.Version = 99 }},
		{name: "ShouldRefuseAnotherIssuer", change: func(r *Result) { r.Issuer = "https://other.example.com" }},
		{name: "ShouldRefuseAnotherClient", change: func(r *Result) { r.ClientID = "other" }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, expiry := range []time.Time{testNow.Add(time.Hour), testNow} {
				test := newSourceTest(t)
				result := storedResult(test.client, expiry)
				tc.change(result)

				token, err := test.client.TokenSource(result).Token(t.Context())

				require.ErrorIs(t, err, ErrResultInvalid)
				assert.Nil(t, token)
				assert.Zero(t, test.provider.calls.Load(), "no request is made")
			}
		})
	}
}

type sourceTest struct {
	callbackTest
}

func newSourceTest(t *testing.T) sourceTest {
	t.Helper()

	test := sourceTest{callbackTest: newCallbackTest(t, nil)}
	test.respond(http.StatusOK, map[string]any{paramAccessToken: testNewAccessToken, paramTokenType: tokenTypeBearer, paramRefreshToken: testNewRefresh, paramExpiresIn: 60})

	return test
}

func (s sourceTest) refreshes() int {
	s.token.mu.Lock()
	defer s.token.mu.Unlock()

	return len(s.token.requests)
}

func (s sourceTest) blockRefresh() (received <-chan struct{}, release chan<- struct{}) {
	arrived, released := make(chan struct{}, 1), make(chan struct{})

	s.token.mu.Lock()
	defer s.token.mu.Unlock()

	respond := s.token.responses[0]
	s.token.responses = []http.HandlerFunc{func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}

		<-released

		respond(w, r)
	}}

	return arrived, released
}

func storedResult(client *Client, expiry time.Time) *Result {
	result := client.ResultFromRefreshToken(testRefresh, WithResultScopes("api"))
	result.Token.AccessToken = testAccessToken
	result.Token.TokenType = tokenTypeBearer
	result.Token.Expiry = expiry

	return result
}

func bubbleSource(t *testing.T, respond func(req *http.Request, n int64) (*http.Response, error), lifetime time.Duration, opts ...TokenSourceOption) *RefreshingTokenSource {
	t.Helper()

	var requests atomic.Int64

	client, err := NewClient(Config{
		Issuer:    "https://issuer.example",
		ClientID:  "client",
		Auth:      NoClientSecret(),
		Discovery: DiscoveryDisabled,
		Metadata:  Metadata{TokenEndpoint: "https://issuer.example/token"},
		HTTPClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return respond(req, requests.Add(1))
		})},
	})
	require.NoError(t, err)

	return client.TokenSource(storedResult(client, time.Now().Add(lifetime)), opts...)
}

func tokens(req *http.Request, n int64) (*http.Response, error) {
	body := fmt.Sprintf(`{"access_token":"access-%d","token_type":"Bearer","refresh_token":"refresh-%d","expires_in":3600}`, n, n)

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{headerContentType: {contentTypeJSON}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

type movingClock struct {
	elapsed atomic.Int64
}

func (c *movingClock) Now() time.Time {
	return testNow.Add(time.Duration(c.elapsed.Load()))
}

func (c *movingClock) advance(d time.Duration) {
	c.elapsed.Add(int64(d))
}

func failingSource(t *testing.T, respond func(refreshTest, *Result) http.HandlerFunc) (*RefreshingTokenSource, *movingClock, func() int) {
	t.Helper()

	clock := &movingClock{}
	test := newRefreshTest(t, func(c *Config) { c.Clock = clock.Now })

	result := test.signIn(t, nil)
	result.Token.AccessToken = testAccessToken
	result.Token.Expiry = testNow.Add(5 * time.Second)

	test.token.mu.Lock()
	test.token.responses = []http.HandlerFunc{respond(test, result)}
	test.token.mu.Unlock()

	return test.client.TokenSource(result), clock, sourceTest(test).refreshes
}
