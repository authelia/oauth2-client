// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlight(t *testing.T) {
	testCases := []struct {
		name     string
		work     func() (int, error)
		expected int
		err      error
	}{
		{name: "ShouldShareSuccess", work: func() (int, error) { return 1, nil }, expected: 1},
		{name: "ShouldShareFailure", work: func() (int, error) { return 0, ErrDiscoveryFailed }, err: ErrDiscoveryFailed},
		{name: "ShouldReleaseWaitersOnPanic", work: func() (int, error) { panic(testSecret) }, err: errFlightAborted},
		{name: "ShouldReleaseWaitersOnGoexit", work: func() (int, error) {
			runtime.Goexit()

			return 1, nil
		}, err: errFlightAborted},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				f     flight[int]
				calls int
			)

			release := make(chan struct{})

			results := joinFlight(t, &f, 5, func(context.Context) (int, error) {
				calls++

				<-release

				return tc.work()
			})

			close(release)

			for range 5 {
				result := <-results

				assert.Equal(t, tc.expected, result.value)
				assert.ErrorIs(t, result.err, tc.err)

				if result.err != nil {
					assert.NotContains(t, result.err.Error(), testSecret)
				}
			}

			assert.Equal(t, 1, calls)

			value, err := f.do(t.Context(), nil, func(context.Context) (int, error) { return 2, nil }, nil)
			require.NoError(t, err)
			assert.Equal(t, 2, value)
		})
	}
}

func TestFlightShouldUseCachedValue(t *testing.T) {
	var f flight[int]

	value, err := f.do(t.Context(), func() (int, bool) { return 3, true }, func(context.Context) (int, error) {
		assert.Fail(t, "the work must not run")

		return 0, nil
	}, nil)

	require.NoError(t, err)
	assert.Equal(t, 3, value)
}

func TestFlightShouldDetachTheWork(t *testing.T) {
	var f flight[int]

	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	observed := make(chan error, 1)
	remaining := make(chan time.Duration, 1)

	cancel()

	_, err := f.do(ctx, nil, func(ctx context.Context) (int, error) {
		deadline, _ := ctx.Deadline()
		remaining <- time.Until(deadline)

		<-release

		observed <- ctx.Err()

		return 0, nil
	}, nil)

	require.ErrorIs(t, err, context.Canceled)
	assert.InDelta(t, 30*time.Second, <-remaining, float64(5*time.Second))

	close(release)

	assert.NoError(t, <-observed)
}

func TestFlightShouldSettleBeforeTheWaitersAreReleased(t *testing.T) {
	var (
		f       flight[int]
		settled []flightResult
	)

	value, err := f.do(t.Context(), nil, func(context.Context) (int, error) { return 4, ErrDiscoveryFailed }, func(value int, err error) {
		settled = append(settled, flightResult{value: value, err: err})
	})

	require.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.Equal(t, 4, value)
	assert.Equal(t, []flightResult{{value: 4, err: ErrDiscoveryFailed}}, settled)
}

func TestFlightShouldEndAStuckCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var (
			f       flight[int]
			settled []flightResult
		)

		stuck, newer := make(chan struct{}), make(chan struct{})
		settle := func(value int, err error) { settled = append(settled, flightResult{value: value, err: err}) }
		start := time.Now()

		_, err := f.do(t.Context(), nil, func(context.Context) (int, error) {
			<-stuck

			return 1, nil
		}, settle)

		require.ErrorIs(t, err, errFlightAborted)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, flightTimeout, time.Since(start))

		results := make(chan flightResult, 2)
		join := func() {
			value, err := f.do(t.Context(), nil, func(context.Context) (int, error) {
				<-newer

				return 2, nil
			}, settle)

			results <- flightResult{value: value, err: err}
		}

		go join()

		synctest.Wait()

		close(stuck)
		synctest.Wait()

		go join()

		synctest.Wait()
		assert.Empty(t, results)

		close(newer)

		for range 2 {
			assert.Equal(t, flightResult{value: 2}, <-results)
		}

		require.Len(t, settled, 2)
		assert.ErrorIs(t, settled[0].err, errFlightAborted)
		assert.Equal(t, flightResult{value: 2}, settled[1])
	})
}

func TestFlightShouldReleaseACancelledWaiter(t *testing.T) {
	var f flight[int]

	release := make(chan struct{})
	work := func(context.Context) (int, error) {
		<-release

		return 1, nil
	}

	others := joinFlight(t, &f, 2, work)

	ctx, cancel := context.WithCancel(t.Context())
	waiting := make(chan struct{}, 1)
	cancelled := make(chan error, 1)

	go func() {
		_, err := f.do(&waitingContext{Context: ctx, waiting: waiting}, nil, work, nil)
		cancelled <- err
	}()

	<-waiting
	cancel()

	require.ErrorIs(t, <-cancelled, context.Canceled)

	close(release)

	for range 2 {
		assert.Equal(t, flightResult{value: 1}, <-others)
	}
}

func TestFlightShouldKeepAnOutcomeWhichArrivesAtTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	for range 100 {
		returned := make(chan flightOutcome[int], 1)
		returned <- flightOutcome[int]{value: 1}

		require.Equal(t, flightOutcome[int]{value: 1}, await(ctx, returned))
	}

	outcome := await(ctx, make(chan flightOutcome[int]))

	require.ErrorIs(t, outcome.err, errFlightAborted)
	require.ErrorIs(t, outcome.err, context.Canceled)
}

func TestFlightShouldAllowItsOwnTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := flight[int]{timeout: time.Minute}

		stuck := make(chan struct{})
		defer close(stuck)

		start := time.Now()

		deadlines := make(chan time.Time, 1)

		_, err := f.do(t.Context(), nil, func(ctx context.Context) (int, error) {
			deadline, _ := ctx.Deadline()
			deadlines <- deadline

			<-stuck

			return 0, nil
		}, nil)

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, time.Minute, time.Since(start))
		assert.Equal(t, start.Add(time.Minute), <-deadlines)
	})
}

func TestFlightShouldReleaseTheLockAfterAPanicOfCached(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f flight[int]

		work := func(context.Context) (int, error) { return 1, nil }

		assert.PanicsWithValue(t, "clock", func() {
			_, _ = f.do(t.Context(), func() (int, bool) { panic("clock") }, work, nil)
		})

		require.True(t, f.mu.TryLock(), "the lock is still held")
		f.mu.Unlock()

		value, err := f.do(t.Context(), nil, work, nil)

		require.NoError(t, err)
		assert.Equal(t, 1, value)
	})
}

type waitingContext struct {
	context.Context

	once    sync.Once
	waiting chan<- struct{}
}

func (c *waitingContext) Done() <-chan struct{} {
	c.once.Do(func() { c.waiting <- struct{}{} })

	return c.Context.Done()
}

type flightResult struct {
	value int
	err   error
}

func joinFlight(t *testing.T, f *flight[int], n int, work func(context.Context) (int, error)) <-chan flightResult {
	t.Helper()

	waiting := make(chan struct{}, n)
	results := make(chan flightResult, n)

	for range n {
		ctx := &waitingContext{Context: t.Context(), waiting: waiting}

		go func() {
			value, err := f.do(ctx, nil, work, nil)
			results <- flightResult{value: value, err: err}
		}()
	}

	for range n {
		<-waiting
	}

	return results
}
