// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"maps"
	"sync"
	"time"
)

// LogoutReplay remembers which Logout Tokens were used, so that [Client.BackChannelLogout] does nothing for one which
// is sent again. It is safe for concurrent use.
//
// A key stands for one token. It is 43 characters of base64url, without padding, and has nothing of the token which can
// be read, so it can be used as it is in a name of Redis, after a prefix of the application, or as the primary key of a
// column of SQL. The keys of two clients or issuers differ, so they may share a store.
//
// Processes may share a store too, which is what protects an application which runs more than one. But share it only
// between processes which share their sessions, or whose function reaches the sessions of all of them: once one process
// has recorded a token, the others do nothing for it. A process which ends only its own sessions, and is given each
// token itself, keeps a store of its own.
//
// The two methods need not be atomic with each other. Two calls of BackChannelLogout for one token may both be told
// that it was not used, and then both end the sessions, which does no harm. For the same reason a replica which is
// behind will do. In Redis the methods are 'EXISTS key' and 'SET key 1' with 'PXAT' or 'EXAT' for the expiry; in SQL
// they are a 'SELECT' of the key whose expiry has not passed, and an 'INSERT' which ignores a duplicate.
//
// An error of either method is returned by BackChannelLogout, and the server should then be answered so that it sends
// the token again. A store which cannot answer must return an error, and not false or nil. Its errors must not wrap
// [ErrLogoutTokenInvalid], as the token would then not be sent again.
type LogoutReplay interface {
	// Used reports whether the key was recorded and has not expired. A key which is not known is false without an error.
	Used(ctx context.Context, key string) (bool, error)

	// Record keeps the key until expires, which is no sooner than the token can be accepted, also by a process whose clock
	// is behind by the leeway. It may be removed at any time after that, and keeping it longer does no harm, so a store
	// which keeps whole seconds rounds up. The time is no later than the year 9999. A key which is recorded already is not
	// an error.
	Record(ctx context.Context, key string, expires time.Time) error
}

type memoryReplay struct {
	now func() time.Time

	mu      sync.Mutex
	entries map[string]time.Time
	swept   time.Time
}

func newMemoryReplay(now func() time.Time) *memoryReplay {
	return &memoryReplay{now: now, entries: map[string]time.Time{}}
}

// Used implements [LogoutReplay].
func (m *memoryReplay) Used(_ context.Context, key string) (bool, error) {
	// The clock of the caller may panic or be slow, so it is never read with the lock held.
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	expires, ok := m.entries[key]

	return ok && now.Before(expires), nil
}

// Record implements [LogoutReplay].
func (m *memoryReplay) Record(_ context.Context, key string, expires time.Time) error {
	now := m.now()

	m.mu.Lock()
	defer m.mu.Unlock()

	// A clock which jumped ahead and came back would otherwise stop this until it reached that time again.
	if now.Sub(m.swept) >= replaySweepInterval || now.Before(m.swept) {
		maps.DeleteFunc(m.entries, func(_ string, expiry time.Time) bool { return !now.Before(expiry) })
		m.swept = now
	}

	m.entries[key] = expires

	return nil
}
