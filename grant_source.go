// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
)

type grantTokenSource struct {
	client *Client
	grant  func(context.Context) (*Result, error)
	flight flight[*Token]

	mu sync.Mutex

	token *Token

	failed bool
}

// GrantTokenSourceOption configures the [TokenSource] which [Client.GrantTokenSource] returns. There are none yet.
type GrantTokenSourceOption func(*grantTokenSourceOptions)

type grantTokenSourceOptions struct{}

// GrantTokenSource returns a source which calls grant for a token when it has none, or when the expiry of its token is
// known and is within 10 seconds. It is for the grants whose response normally has no refresh token, such as
// [Client.ClientCredentials] and [Client.JWTBearer]. It is safe for concurrent use.
//
// One call of grant runs at a time, and its outcome is shared by every caller which waits for it. A caller whose ctx ends
// returns early, and the call continues. The function is given a context which ends after 30 seconds, and it must honor
// it, as a call may overlap with an earlier call which ignored its context. What that one returns is dropped. The function
// must not call Token of the same source, which would wait for itself.
//
// A result which is not one of this client and issuer, which has no access token or whose 'DPoP' token has no
// thumbprint, is [ErrResultInvalid], as is a nil function. These are failures, like an error of grant, a panic in it and
// a call which does not end in time.
//
// Warning: when a call fails and the current access token has not expired, that token is returned and grant is not called
// again until it expires, so the failure is not visible before then. Without such a token each call tries again and
// returns the error.
//
// A token whose expiry is not known, as the server sent no 'expires_in', is returned for ever. When the server documents a
// lifetime, grant can set the Token.Expiry of the result before it returns it. The source cannot be told that a token was
// revoked early, or that an API refuses it: make a new source for that.
//
// With [Config.DPoP] each grant of the [Client] calls the NewKey method of [DPoPKeys], so the source does at each renewal,
// and a store with one key for each login gains a key each time. Use [StaticDPoPKey] for such a client.
//
// The context of grant has the values of that of whichever caller started the call, and the token goes to every caller. So
// grant must not choose the token by such a value, such as a user or a tenant: use a source for each. The values must stay
// readable after that caller has returned.
func (c *Client) GrantTokenSource(grant func(ctx context.Context) (*Result, error), opts ...GrantTokenSourceOption) TokenSource {
	options := &grantTokenSourceOptions{}

	for _, opt := range opts {
		opt(options)
	}

	return &grantTokenSource{client: c, grant: grant}
}

// Token implements [TokenSource].
func (s *grantTokenSource) Token(ctx context.Context) (*Token, error) {
	token, err := s.flight.do(ctx, s.current, s.request, s.settle)
	if err != nil {
		// A call which failed leaves the current token in use until it expires.
		kept, ok := s.current()
		if !ok {
			return nil, err
		}

		token = kept
	}

	return token.clone(), nil
}

// Format implements [fmt.Formatter], so that no verb prints the tokens.
func (s *grantTokenSource) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.redacted())
}

// LogValue implements [slog.LogValuer].
func (s *grantTokenSource) LogValue() slog.Value {
	return slog.StringValue(s.redacted())
}

func (s *grantTokenSource) redacted() string {
	value := noValue
	if token, _ := s.load(); token != nil {
		value = token.String()
	}

	return "GrantTokenSource{" + value + "}"
}

func (s *grantTokenSource) load() (token *Token, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.token, s.failed
}

func (s *grantTokenSource) current() (*Token, bool) {
	token, failed := s.load()
	if token == nil {
		return nil, false
	}

	// The clock is supplied by the caller, so it is not read with the lock of the source held. The flight does hold its own
	// when it asks for the current token, so the clock must not use the source.
	now := s.client.config.Clock()

	if needsRenewal(token, now, defaultRefreshMargin) && (!failed || !unexpiredAt(token, now)) {
		return nil, false
	}

	return token, true
}

func (s *grantTokenSource) request(ctx context.Context) (*Token, error) {
	if s.grant == nil {
		return nil, fmt.Errorf("%w: there is no grant function", ErrResultInvalid)
	}

	result, err := s.grant(ctx)
	if err != nil {
		return nil, err
	}

	if err = s.client.checkResult(result); err != nil {
		return nil, err
	}

	if result.Token.AccessToken == "" {
		return nil, fmt.Errorf("%w: there is no access token", ErrResultInvalid)
	}

	return result.Token.clone(), nil
}

func (s *grantTokenSource) settle(token *Token, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.failed = err != nil; !s.failed {
		s.token = token
	}
}
