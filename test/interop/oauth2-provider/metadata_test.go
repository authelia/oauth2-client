// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-resilient/resilient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	rp "authelia.com/client/oauth2"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

func TestMetadataWithResilient(t *testing.T) {
	interop.SkipShort(t)

	setup := func(t *testing.T, opts ...resilient.Option) (*metadataServer, *rp.Client) {
		t.Helper()

		server := &metadataServer{}
		server.server = httptest.NewTLSServer(server)
		t.Cleanup(server.server.Close)
		server.publish("/token")

		client, err := rp.NewClient(rp.Config{
			Issuer:      server.server.URL,
			ClientID:    clientID,
			Auth:        rp.NoClientSecret(),
			FetchClient: resilient.New(append([]resilient.Option{resilient.WithHTTPClient(server.server.Client()), resilient.WithRetryWait(time.Millisecond, time.Millisecond)}, opts...)...),
		})
		require.NoError(t, err)

		return server, client
	}

	testCases := []struct {
		name    string
		options []resilient.CacheOption
	}{{name: "ETag", options: nil}, {name: "Freshness", options: []resilient.CacheOption{resilient.WithFreshness()}}}

	for _, tc := range testCases {
		t.Run("ShouldOnlyReadAChangedDocument"+tc.name, func(t *testing.T) {
			server, client := setup(t, resilient.WithETagCache(resilient.NewMemoryCache(16), tc.options...))

			require.NoError(t, client.RefreshMetadata(t.Context()))
			assert.Equal(t, "/token", server.tokenPath(t, client))

			require.NoError(t, client.RefreshMetadata(t.Context()))
			assert.Equal(t, "/token", server.tokenPath(t, client))
			assert.Equal(t, int64(1), server.sent.Load())
			assert.Equal(t, int64(1), server.unchanged.Load())

			server.publish("/changed")

			require.NoError(t, client.RefreshMetadata(t.Context()))
			assert.Equal(t, "/changed", server.tokenPath(t, client))
			assert.Equal(t, int64(2), server.sent.Load())
			assert.Equal(t, int64(1), server.unchanged.Load())
		})
	}

	t.Run("ShouldRetryAFailure", func(t *testing.T) {
		server, client := setup(t)
		server.failures.Store(2)

		assert.Equal(t, "/token", server.tokenPath(t, client))
		assert.Equal(t, int64(-1), server.failures.Load())
	})
}

type metadataServer struct {
	server    *httptest.Server
	path      atomic.Value
	failures  atomic.Int64
	sent      atomic.Int64
	unchanged atomic.Int64
}

func (s *metadataServer) publish(tokenPath string) {
	s.path.Store(tokenPath)
}

func (s *metadataServer) tokenPath(t *testing.T, client *rp.Client) string {
	t.Helper()

	metadata, err := client.Resolve(t.Context())
	require.NoError(t, err)

	return metadata.TokenEndpoint[len(s.server.URL):]
}

func (s *metadataServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.failures.Add(-1) >= 0 {
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	path, _ := s.path.Load().(string)
	tag := `"` + path + `"`

	w.Header().Set(headerETag, tag)
	w.Header().Set(headerCacheControl, "max-age=3600")

	if r.Header.Get(headerIfNoneMatch) == tag {
		s.unchanged.Add(1)
		w.WriteHeader(http.StatusNotModified)

		return
	}

	s.sent.Add(1)
	w.Header().Set(headerContentType, contentTypeJSON)
	_, _ = w.Write([]byte(`{"issuer":"` + s.server.URL + `","token_endpoint":"` + s.server.URL + path + `"}`))
}
