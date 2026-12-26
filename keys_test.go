// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestStaticKeys(t *testing.T) {
	set := &jose.JSONWebKeySet{}
	source := StaticKeys(set)

	for _, fresh := range []bool{false, true} {
		actual, err := source.Keys(t.Context(), "", fresh)
		require.NoError(t, err)
		assert.Same(t, set, actual)
	}
}

func TestRemoteKeys(t *testing.T) {
	second := func(t *testing.T) jose.JSONWebKey {
		return jose.JSONWebKey{Key: newTestKeys(t).ecdsa.Public(), KeyID: "second"}
	}

	t.Run("ShouldCacheForTheLifetime", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.serveKeys(second(t))
		jwks.clock.Advance(time.Hour - time.Second)
		assertKeyID(t, source, jwks.URL, false, "first")
		assert.EqualValues(t, 1, jwks.calls.Load())

		jwks.clock.Advance(time.Second)
		assertKeyID(t, source, jwks.URL, false, "second")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	t.Run("ShouldLimitFreshFetches", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.serveKeys(second(t))
		jwks.clock.Advance(10*time.Second - time.Nanosecond)
		assertKeyID(t, source, jwks.URL, true, "first")
		assert.EqualValues(t, 1, jwks.calls.Load())

		jwks.clock.Advance(time.Second)
		assertKeyID(t, source, jwks.URL, true, "second")
		assertKeyID(t, source, jwks.URL, true, "second")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	t.Run("ShouldAskCachesToRevalidate", func(t *testing.T) {
		jwks := newTestJWKS(t)
		respond := *jwks.response.Load()

		jwks.respond(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, cacheNoCache, r.Header.Get(headerCacheControl))
			respond(w, r)
		})

		assertKeyID(t, jwks.source(), jwks.URL, false, "first")
	})

	t.Run("ShouldFetchForTheFirstFreshCall", func(t *testing.T) {
		jwks := newTestJWKS(t)

		assertKeyID(t, jwks.source(), jwks.URL, true, "first")
		assert.EqualValues(t, 1, jwks.calls.Load())
	})

	t.Run("ShouldUseTheConfiguredDurations", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := NewRemoteKeys(RemoteKeysConfig{HTTPClient: jwks.Client(), Clock: jwks.clock.Now, Lifetime: time.Minute, MinimumFreshInterval: time.Second})

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.clock.Advance(time.Second)
		assertKeyID(t, source, jwks.URL, true, "first")
		jwks.clock.Advance(time.Minute)
		assertKeyID(t, source, jwks.URL, false, "first")
		assert.EqualValues(t, 3, jwks.calls.Load())
	})

	t.Run("ShouldNotLimitFreshFetchesWithANegativeInterval", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := NewRemoteKeys(RemoteKeysConfig{HTTPClient: jwks.Client(), Clock: jwks.clock.Now, MinimumFreshInterval: -1})

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.serveKeys(second(t))
		jwks.clock.Advance(-time.Second)
		assertKeyID(t, source, jwks.URL, true, "second")
		assertKeyID(t, source, jwks.URL, false, "second")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	t.Run("ShouldNotCacheAFailureForOrdinaryCalls", func(t *testing.T) {
		jwks := newTestJWKS(t)
		jwks.respond(serveBody(http.StatusInternalServerError, ""))

		source := jwks.source()

		_, err := source.Keys(t.Context(), jwks.URL, false)
		require.Error(t, err)

		jwks.serveKeys(second(t))
		assertKeyID(t, source, jwks.URL, false, "second")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	t.Run("ShouldLimitFreshFetchesAfterAFailure", func(t *testing.T) {
		jwks := newTestJWKS(t)
		jwks.respond(serveBody(http.StatusInternalServerError, ""))

		source := jwks.source()

		var serverError *ServerError

		for range 2 {
			_, err := source.Keys(t.Context(), jwks.URL, true)
			require.ErrorAs(t, err, &serverError)
		}

		assert.EqualValues(t, 1, jwks.calls.Load())
	})

	t.Run("ShouldReturnAFailureAndKeepTheCachedSet", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.respond(serveBody(http.StatusInternalServerError, ""))
		jwks.clock.Advance(11 * time.Second)

		_, err := source.Keys(t.Context(), jwks.URL, true)
		require.Error(t, err)

		assertKeyID(t, source, jwks.URL, true, "first")
		assertKeyID(t, source, jwks.URL, false, "first")
		assert.EqualValues(t, 2, jwks.calls.Load())

		jwks.clock.Advance(time.Hour)

		_, err = source.Keys(t.Context(), jwks.URL, false)
		require.Error(t, err)
	})

	t.Run("ShouldNotReturnAnExpiredSetToAFreshCall", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.respond(serveBody(http.StatusInternalServerError, ""))
		jwks.clock.Advance(time.Hour)

		for _, fresh := range []bool{false, true} {
			set, err := source.Keys(t.Context(), jwks.URL, fresh)

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Nil(t, set)
		}

		assert.EqualValues(t, 2, jwks.calls.Load())

		jwks.serveKeys(second(t))
		assertKeyID(t, source, jwks.URL, false, "second")
	})

	t.Run("ShouldFetchForAFreshCallWhenTheLifetimeIsShorterThanTheInterval", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := NewRemoteKeys(RemoteKeysConfig{HTTPClient: jwks.Client(), Clock: jwks.clock.Now, Lifetime: time.Second})

		assertKeyID(t, source, jwks.URL, false, "first")
		jwks.serveKeys(second(t))
		jwks.clock.Advance(time.Second)
		assertKeyID(t, source, jwks.URL, true, "second")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	t.Run("ShouldKeepTheURIsApart", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()

		assertKeyID(t, source, jwks.URL+"/a", false, "first")
		jwks.serveKeys(second(t))
		assertKeyID(t, source, jwks.URL+"/b", true, "second")
		assertKeyID(t, source, jwks.URL+"/a", false, "first")
		assert.EqualValues(t, 2, jwks.calls.Load())
	})

	for _, fresh := range []bool{false, true} {
		name := "ShouldMergeConcurrentCallers"
		if fresh {
			name = "ShouldMergeConcurrentFreshCallers"
		}

		t.Run(name, func(t *testing.T) {
			jwks := newTestJWKS(t)
			source := jwks.source()

			if fresh {
				assertKeyID(t, source, jwks.URL, false, "first")
				jwks.clock.Advance(11 * time.Second)
			}

			before := jwks.calls.Load()
			release := make(chan struct{})
			handler := *jwks.response.Load()

			jwks.respond(func(w http.ResponseWriter, r *http.Request) {
				<-release
				handler(w, r)
			})

			waiting := make(chan struct{}, 20)
			results := make(chan error, 20)

			for range 20 {
				ctx := &waitingContext{Context: t.Context(), waiting: waiting}

				go func() {
					_, err := source.Keys(ctx, jwks.URL, fresh)
					results <- err
				}()
			}

			for range 20 {
				<-waiting
			}

			close(release)

			for range 20 {
				require.NoError(t, <-results)
			}

			assert.EqualValues(t, 1, jwks.calls.Load()-before)
		})
	}

	t.Run("ShouldNotFailTheOthersWhenOneWaiterIsCancelled", func(t *testing.T) {
		jwks := newTestJWKS(t)
		source := jwks.source()
		release := make(chan struct{})
		handler := *jwks.response.Load()

		jwks.respond(func(w http.ResponseWriter, r *http.Request) {
			<-release
			handler(w, r)
		})

		ctx, cancel := context.WithCancel(t.Context())
		waiting := make(chan struct{}, 2)
		cancelled, other := make(chan error, 1), make(chan error, 1)

		go func() {
			_, err := source.Keys(&waitingContext{Context: ctx, waiting: waiting}, jwks.URL, false)
			cancelled <- err
		}()

		<-waiting

		go func() {
			_, err := source.Keys(&waitingContext{Context: t.Context(), waiting: waiting}, jwks.URL, false)
			other <- err
		}()

		<-waiting
		cancel()
		require.ErrorIs(t, <-cancelled, context.Canceled)

		close(release)
		require.NoError(t, <-other)
		assert.EqualValues(t, 1, jwks.calls.Load())
	})
}

func TestRemoteKeysReplace(t *testing.T) {
	testCases := []struct {
		name     string
		failed   bool
		uri      string
		expected int64
		err      error
	}{
		{name: "ShouldFetchWithinTheIntervalWhenTheKnownSetFailed", failed: true, expected: 2},
		{name: "ShouldReturnASetWhichAnotherCallerFetched", expected: 1},
		{name: "ShouldRefuseAnInsecureURL", uri: "http://idp.example.com/jwks", expected: 1, err: ErrURLInsecure},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwks := newTestJWKS(t)

			source, ok := jwks.source().(*remoteKeys)
			require.True(t, ok)

			known, err := source.Keys(t.Context(), jwks.URL, false)
			require.NoError(t, err)

			failed := &jose.JSONWebKeySet{}
			if tc.failed {
				failed = known
			}

			set, err := source.replace(t.Context(), cmp.Or(tc.uri, jwks.URL), failed)
			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, tc.expected, jwks.calls.Load())

			if tc.err == nil {
				assert.Equal(t, known, set)
				assert.Equal(t, !tc.failed, known == set)
			}
		})
	}
}

func TestRemoteKeysShouldRefuseResponses(t *testing.T) {
	testCases := []struct {
		name    string
		handler http.HandlerFunc
		status  int
		err     error
	}{
		{name: "ShouldRefuseServerError", handler: serveBody(http.StatusInternalServerError, testSecret), status: http.StatusInternalServerError},
		{name: "ShouldRefuseNotFound", handler: serveBody(http.StatusNotFound, ""), status: http.StatusNotFound},
		{name: "ShouldRefuseRedirectWithoutLocation", handler: serveBody(http.StatusFound, `{"keys":[]}`), status: http.StatusFound},
		{name: "ShouldRefuseCreated", handler: serveBody(http.StatusCreated, `{"keys":[]}`), status: http.StatusCreated},
		{name: "ShouldRefuseNotJSON", handler: serveBody(http.StatusOK, testSecret), err: ErrResponseInvalid},
		{name: "ShouldRefuseNull", handler: serveBody(http.StatusOK, "null"), err: ErrResponseInvalid},
		{name: "ShouldRefuseNoKeysMember", handler: serveBody(http.StatusOK, "{}"), err: ErrResponseInvalid},
		{name: "ShouldRefuseDuplicateMember", handler: serveBody(http.StatusOK, `{"keys":[],"keys":[]}`), err: ErrResponseInvalid},
		{name: "ShouldRefuseTooLarge", handler: serveBody(http.StatusOK, strings.Repeat(" ", int(limitJWKS)+1)), err: ErrResponseTooLarge},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwks := newTestJWKS(t)
			jwks.respond(tc.handler)

			set, err := jwks.source().Keys(t.Context(), jwks.URL, false)
			assert.Nil(t, set)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), testSecret)

			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			var serverError *ServerError

			require.ErrorAs(t, err, &serverError)
			assert.Equal(t, EndpointJWKS, serverError.Endpoint)
			assert.Equal(t, tc.status, serverError.StatusCode)
		})
	}
}

func TestRemoteKeysShouldCheckTheURL(t *testing.T) {
	server := newPlainTestServer(t, serveJSON(http.StatusOK, jose.JSONWebKeySet{}))

	for _, uri := range []string{server.URL, "", "/jwks"} {
		_, err := NewRemoteKeys(RemoteKeysConfig{}).Keys(t.Context(), uri, false)
		require.ErrorIs(t, err, ErrURLInsecure)
	}

	assert.Zero(t, server.calls.Load())

	set, err := NewRemoteKeys(RemoteKeysConfig{AllowInsecureLoopback: true}).Keys(t.Context(), server.URL, false)
	require.NoError(t, err)
	assert.Empty(t, set.Keys)
}

func TestRemoteKeysShouldSkipUnknownKeyTypes(t *testing.T) {
	valid, err := jose.JSONWebKey{Key: newTestKeys(t).rsa.Public(), KeyID: "first"}.MarshalJSON()
	require.NoError(t, err)

	jwks := newTestJWKS(t)
	jwks.respond(serveBody(http.StatusOK, `{"keys":[{"kty":"FUTURE"},`+string(valid)+`]}`))

	assertKeyID(t, jwks.source(), jwks.URL, false, "first")
}

func TestRemoteKeysShouldEndAStuckFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int64

		stuck := make(chan struct{})

		source := NewRemoteKeys(RemoteKeysConfig{HTTPClient: &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			body := `{"keys":[]}`

			if calls.Add(1) == 1 {
				<-stuck

				body = `{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`
			}

			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
		})}})

		_, err := source.Keys(t.Context(), "https://idp.example.com/a", false)
		require.ErrorIs(t, err, context.DeadlineExceeded)

		for _, uri := range []string{"https://idp.example.com/b", "https://idp.example.com/a"} {
			set, err := source.Keys(t.Context(), uri, false)
			require.NoError(t, err)
			assert.Empty(t, set.Keys)
		}

		close(stuck)
		synctest.Wait()

		set, err := source.Keys(t.Context(), "https://idp.example.com/a", false)
		require.NoError(t, err)
		assert.Empty(t, set.Keys)
		assert.EqualValues(t, 3, calls.Load())
	})
}

func TestRemoteKeysShouldNotStayLockedAfterAPanicOfTheClock(t *testing.T) {
	testCases := []struct {
		name  string
		fresh bool
		read  int64
	}{
		{name: "ShouldRecoverWhenTheFirstCallPanicsBeforeTheFlight", read: 1},
		{name: "ShouldRecoverWhenTheFirstCallPanicsInTheFlight", read: 2},
		{name: "ShouldRecoverWhenTheFirstCallPanicsInTheFetch", read: 3},
		{name: "ShouldRecoverWhenAFreshCallPanicsInTheFlight", fresh: true, read: 1},
		{name: "ShouldRecoverWhenAFreshCallPanicsInTheFetch", fresh: true, read: 2},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jwks := newTestJWKS(t)

			var reads atomic.Int64

			source := NewRemoteKeys(RemoteKeysConfig{HTTPClient: jwks.Client(), Clock: func() time.Time {
				if reads.Add(1) == tc.read {
					panic("the clock failed")
				}

				return testNow
			}})

			call := func() error {
				returned := make(chan error, 1)

				go func() {
					defer func() {
						if recovered := recover(); recovered != nil {
							returned <- fmt.Errorf("panic: %v", recovered)
						}
					}()

					_, err := source.Keys(t.Context(), jwks.URL, tc.fresh)
					returned <- err
				}()

				select {
				case err := <-returned:
					return err
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the call did not return")

					return nil
				}
			}

			require.Error(t, call())
			require.NoError(t, call())
		})
	}
}

type testClock struct {
	offset atomic.Int64
}

func (c *testClock) Now() time.Time {
	return testNow.Add(time.Duration(c.offset.Load()))
}

func (c *testClock) Advance(d time.Duration) {
	c.offset.Add(int64(d))
}

type testJWKS struct {
	*testServer

	clock    testClock
	response atomic.Pointer[http.HandlerFunc]
}

func newTestJWKS(t *testing.T) *testJWKS {
	t.Helper()

	jwks := &testJWKS{}

	jwks.testServer = newTLSTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		(*jwks.response.Load())(w, r)
	})

	jwks.serveKeys(jose.JSONWebKey{Key: newTestKeys(t).rsa.Public(), KeyID: "first"})

	return jwks
}

func (j *testJWKS) respond(handler http.HandlerFunc) {
	j.response.Store(&handler)
}

func (j *testJWKS) serveKeys(keys ...jose.JSONWebKey) {
	j.respond(serveJSON(http.StatusOK, jose.JSONWebKeySet{Keys: keys}))
}

func (j *testJWKS) source() KeySource {
	return NewRemoteKeys(RemoteKeysConfig{HTTPClient: j.Client(), Clock: j.clock.Now})
}

func serveBody(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func assertKeyID(t *testing.T, source KeySource, uri string, fresh bool, kid string) {
	t.Helper()

	set, err := source.Keys(t.Context(), uri, fresh)
	require.NoError(t, err)
	require.Len(t, set.Keys, 1)
	assert.Equal(t, kid, set.Keys[0].KeyID)
}
