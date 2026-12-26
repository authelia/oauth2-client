// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"fmt"
	"sync"
	"time"
)

type flight[T any] struct {
	timeout time.Duration

	mu   sync.Mutex
	call *flightCall[T]
}

type flightCall[T any] struct {
	done    chan struct{}
	outcome flightOutcome[T]
}

type flightOutcome[T any] struct {
	value T
	err   error
}

func (f *flight[T]) do(ctx context.Context, cached func() (T, bool), work func(context.Context) (T, error), settle func(T, error)) (value T, err error) {
	call, value := f.join(ctx, cached, work, settle)
	if call == nil {
		return value, nil
	}

	select {
	case <-call.done:
		return call.outcome.value, call.outcome.err
	case <-ctx.Done():
		return value, ctx.Err()
	}
}

func (f *flight[T]) join(ctx context.Context, cached func() (T, bool), work func(context.Context) (T, error), settle func(T, error)) (call *flightCall[T], value T) {
	f.mu.Lock()

	// The cached function may use the clock of the caller, which may panic.
	defer f.mu.Unlock()

	if f.call != nil {
		return f.call, value
	}

	if cached != nil {
		if found, ok := cached(); ok {
			return nil, found
		}
	}

	f.call = &flightCall[T]{done: make(chan struct{})}

	go f.run(context.WithoutCancel(ctx), f.call, work, settle)

	return f.call, value
}

func (f *flight[T]) run(ctx context.Context, call *flightCall[T], work func(context.Context) (T, error), settle func(T, error)) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(f.timeout, flightTimeout))
	defer cancel()

	// The buffer lets work which returns late end its goroutine.
	returned := make(chan flightOutcome[T], 1)

	go perform(ctx, work, returned)

	call.outcome = await(ctx, returned)

	if settle != nil {
		settle(call.outcome.value, call.outcome.err)
	}

	f.mu.Lock()
	f.call = nil
	f.mu.Unlock()

	close(call.done)
}

func await[T any](ctx context.Context, returned <-chan flightOutcome[T]) flightOutcome[T] {
	select {
	case outcome := <-returned:
		return outcome
	case <-ctx.Done():
	}

	// Both may have been ready, and a select then picks either.
	select {
	case outcome := <-returned:
		return outcome
	default:
		return flightOutcome[T]{err: fmt.Errorf("%w: %w", errFlightAborted, ctx.Err())}
	}
}

func perform[T any](ctx context.Context, work func(context.Context) (T, error), returned chan<- flightOutcome[T]) {
	// This remains if the work ends the goroutine with [runtime.Goexit].
	outcome := flightOutcome[T]{err: errFlightAborted}

	defer func() {
		if recovered := recover(); recovered != nil {
			outcome.err = fmt.Errorf("%w: it panicked with a value of type %T", errFlightAborted, recovered)
		}

		returned <- outcome
	}()

	outcome.value, outcome.err = work(ctx)
}
