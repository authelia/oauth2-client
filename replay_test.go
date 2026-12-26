// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryReplay(t *testing.T) {
	used := func(t *testing.T, replay *memoryReplay, key string) bool {
		t.Helper()

		value, err := replay.Used(t.Context(), key)
		require.NoError(t, err)

		return value
	}

	record := func(t *testing.T, replay *memoryReplay, key string, expires time.Time) {
		t.Helper()

		require.NoError(t, replay.Record(t.Context(), key, expires))
	}

	t.Run("ShouldRememberUntilTheExpiry", func(t *testing.T) {
		clock := &testClock{}
		replay := newMemoryReplay(clock.Now)

		assert.False(t, used(t, replay, "a"))

		record(t, replay, "a", testNow.Add(time.Hour))
		record(t, replay, "a", testNow.Add(time.Hour))

		assert.True(t, used(t, replay, "a"))
		assert.False(t, used(t, replay, "b"))

		clock.Advance(time.Hour - time.Nanosecond)
		assert.True(t, used(t, replay, "a"))

		clock.Advance(time.Nanosecond)
		assert.False(t, used(t, replay, "a"))
	})

	t.Run("ShouldRemoveWhatHasExpiredAtMostOnceAMinute", func(t *testing.T) {
		clock := &testClock{}
		replay := newMemoryReplay(clock.Now)

		record(t, replay, "short", testNow.Add(time.Second))
		record(t, replay, "long", testNow.Add(time.Hour))

		clock.Advance(time.Minute - time.Nanosecond)
		record(t, replay, "early", testNow.Add(time.Hour))
		assert.Len(t, replay.entries, 3)

		clock.Advance(time.Nanosecond)
		record(t, replay, "late", testNow.Add(time.Hour))
		assert.Len(t, replay.entries, 3)
		assert.NotContains(t, replay.entries, "short")
	})

	t.Run("ShouldRemoveAgainAfterAClockWhichCameBack", func(t *testing.T) {
		clock := &testClock{}
		replay := newMemoryReplay(clock.Now)

		clock.Advance(1000 * time.Hour)
		record(t, replay, "ahead", testNow.Add(2000*time.Hour))

		clock.Advance(-1000 * time.Hour)
		record(t, replay, "short", testNow.Add(time.Second))

		clock.Advance(time.Minute)
		record(t, replay, "later", testNow.Add(time.Hour))
		assert.NotContains(t, replay.entries, "short")
	})

	t.Run("ShouldNotReadTheClockWithItsLockHeld", func(t *testing.T) {
		var replay *memoryReplay

		replay = newMemoryReplay(func() time.Time {
			if assert.True(t, replay.mu.TryLock()) {
				replay.mu.Unlock()
			}

			return testNow
		})

		record(t, replay, "a", testNow.Add(time.Hour))
		assert.True(t, used(t, replay, "a"))
	})

	t.Run("ShouldBeSafeForConcurrentUse", func(t *testing.T) {
		clock := &testClock{}
		replay := newMemoryReplay(clock.Now)

		var group sync.WaitGroup

		for i := range 50 {
			group.Go(func() {
				key := strconv.Itoa(i)

				clock.Advance(time.Minute)
				assert.NoError(t, replay.Record(t.Context(), key, testNow.Add(24*time.Hour)))

				value, err := replay.Used(t.Context(), key)
				assert.NoError(t, err)
				assert.True(t, value)
			})
		}

		group.Wait()
	})

	t.Run("ShouldBeTheStoreOfAClientWithoutOne", func(t *testing.T) {
		client := newIDTokenClient(t, newTestKeys(t), nil)

		require.IsType(t, &memoryReplay{}, client.replay)
		assert.Nil(t, client.config.LogoutReplay)
	})
}
