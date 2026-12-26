// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"authelia.com/provider/jose"
)

// StaticKeys returns a [KeySource] which always returns set, whatever URI is asked for. The set is not copied, so it
// must not be modified after this call.
func StaticKeys(set *jose.JSONWebKeySet) KeySource {
	return &staticKeys{set: set}
}

type staticKeys struct {
	set *jose.JSONWebKeySet
}

// Keys implements [KeySource].
func (s *staticKeys) Keys(context.Context, string, bool) (*jose.JSONWebKeySet, error) {
	return s.set, nil
}

// RemoteKeysConfig is the configuration of [NewRemoteKeys].
type RemoteKeysConfig struct {
	// HTTPClient makes the requests, which ask every cache on the way to check that its copy is current. A client with a
	// timeout of 10 seconds is used when it is nil. See [Config.FetchClient] for one which is not an [http.Client].
	HTTPClient HTTPDoer

	// Lifetime is how long a key set is cached. The default is 1 hour.
	Lifetime time.Duration

	// MinimumFreshInterval is the time which must pass after an attempt to fetch a key set before a call which asks for a
	// fresh set makes another. The default is 10 seconds, and there is no limit when it is negative, see
	// [Config.KeysMinimumFreshInterval].
	MinimumFreshInterval time.Duration

	// AllowInsecureLoopback permits 'http' URLs whose host is a loopback address, for development and tests.
	AllowInsecureLoopback bool

	// Clock returns the current time, and must be safe for concurrent use. The default is [time.Now].
	Clock func() time.Time
}

// NewRemoteKeys returns a [KeySource] which fetches the key set at a URI and caches it. Concurrent calls for a URI share
// one request. The sets it returns are shared with the cache and must not be modified.
//
// The key set of every URI which is asked for is kept, and is never removed. The URIs must come from trusted
// configuration, or from the metadata of a trusted issuer, and never from a token.
func NewRemoteKeys(config RemoteKeysConfig) KeySource {
	if config.Lifetime <= 0 {
		config.Lifetime = defaultKeysLifetime
	}

	if config.MinimumFreshInterval == 0 {
		config.MinimumFreshInterval = defaultKeysMinimumFreshInterval
	}

	if config.Clock == nil {
		config.Clock = time.Now
	}

	return &remoteKeys{
		config:  config,
		client:  newFetchingClient(config.HTTPClient, config.AllowInsecureLoopback),
		entries: map[string]*remoteKeySet{},
	}
}

type remoteKeys struct {
	config RemoteKeysConfig
	client HTTPDoer

	mu      sync.Mutex
	entries map[string]*remoteKeySet
}

type remoteKeySet struct {
	flight flight[*jose.JSONWebKeySet]

	set     *jose.JSONWebKeySet
	fetched time.Time

	attempted time.Time
	err       error
}

type keysResult struct {
	set *jose.JSONWebKeySet
	err error
}

// Keys implements [KeySource].
func (r *remoteKeys) Keys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error) {
	if err := checkURL("jwks", uri, r.config.AllowInsecureLoopback); err != nil {
		return nil, err
	}

	entry := r.entry(uri)

	var failed error

	cached := func() (*jose.JSONWebKeySet, bool) {
		result, ok := r.cached(entry, fresh)
		failed = result.err

		return result.set, ok
	}

	if !fresh {
		if set, ok := cached(); ok {
			return set, nil
		}
	}

	set, err := r.obtain(ctx, uri, entry, cached)
	if err == nil {
		err = failed
	}

	if err != nil {
		return nil, fmt.Errorf("failed to obtain the key set: %w", err)
	}

	return set, nil
}

func (r *remoteKeys) replace(ctx context.Context, uri string, failed *jose.JSONWebKeySet) (*jose.JSONWebKeySet, error) {
	if err := checkURL("jwks", uri, r.config.AllowInsecureLoopback); err != nil {
		return nil, err
	}

	entry := r.entry(uri)

	set, err := r.obtain(ctx, uri, entry, func() (*jose.JSONWebKeySet, bool) {
		result, current := r.cached(entry, false)

		return result.set, current && result.set != failed
	})
	if err != nil {
		return nil, fmt.Errorf("failed to obtain the key set: %w", err)
	}

	return set, nil
}

func (r *remoteKeys) obtain(ctx context.Context, uri string, entry *remoteKeySet, cached func() (*jose.JSONWebKeySet, bool)) (*jose.JSONWebKeySet, error) {
	return entry.flight.do(ctx, cached, func(ctx context.Context) (*jose.JSONWebKeySet, error) {
		// The clock of the caller may panic, so it is never read with the lock held, which would stay locked.
		now := r.config.Clock()

		r.mu.Lock()
		entry.attempted = now
		r.mu.Unlock()

		return r.fetch(ctx, uri)
	}, func(set *jose.JSONWebKeySet, err error) {
		r.mu.Lock()
		defer r.mu.Unlock()

		if entry.err = err; err == nil {
			entry.set, entry.fetched = set, entry.attempted
		}
	})
}

func (r *remoteKeys) entry(uri string) *remoteKeySet {
	r.mu.Lock()
	defer r.mu.Unlock()

	entry, ok := r.entries[uri]
	if !ok {
		entry = &remoteKeySet{}
		r.entries[uri] = entry
	}

	return entry
}

func (r *remoteKeys) cached(entry *remoteKeySet, fresh bool) (keysResult, bool) {
	now := r.config.Clock()

	r.mu.Lock()
	defer r.mu.Unlock()

	current := entry.set != nil && now.Sub(entry.fetched) < r.config.Lifetime

	if !fresh {
		return keysResult{set: entry.set}, current
	}

	if r.config.MinimumFreshInterval < 0 || entry.attempted.IsZero() || now.Sub(entry.attempted) >= r.config.MinimumFreshInterval {
		return keysResult{}, false
	}

	if current {
		return keysResult{set: entry.set}, true
	}

	return keysResult{err: entry.err}, entry.err != nil
}

func (r *remoteKeys) fetch(ctx context.Context, uri string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, redactRequestError(err)
	}

	req.Header.Set(headerAccept, contentTypeJWKS+", "+contentTypeJSON)
	req.Header.Set(headerCacheControl, cacheNoCache)

	response, err := doRequest(r.client, req, limitJWKS, false)
	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK {
		return nil, &ServerError{Endpoint: EndpointJWKS, StatusCode: response.Status}
	}

	set := &jose.JSONWebKeySet{}

	// The error is not included as it may quote the document.
	if err = set.UnmarshalJSON(response.Body); err != nil {
		return nil, fmt.Errorf("%w: the document is not a valid key set", ErrResponseInvalid)
	}

	return set, nil
}
