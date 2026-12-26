// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"time"
)

// TokenSource provides tokens.
type TokenSource interface {
	// Token returns a token which can be used now. The caller may change what is returned.
	Token(ctx context.Context) (*Token, error)
}

// StaticTokenSource returns a [TokenSource] which always returns a copy of the token, whether or not it has expired. A
// nil token, or one without an access token, gives [ErrResultInvalid].
func StaticTokenSource(token *Token) TokenSource {
	return staticTokenSource{token: token.clone()}
}

type staticTokenSource struct {
	token *Token
}

// Token implements [TokenSource].
func (s staticTokenSource) Token(context.Context) (*Token, error) {
	if s.token == nil || s.token.AccessToken == "" {
		return nil, fmt.Errorf("%w: there is no access token", ErrResultInvalid)
	}

	return s.token.clone(), nil
}

// Format implements [fmt.Formatter], so that no verb prints the tokens.
func (s staticTokenSource) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.redacted())
}

// LogValue implements [slog.LogValuer].
func (s staticTokenSource) LogValue() slog.Value {
	return slog.StringValue(s.redacted())
}

func (s staticTokenSource) redacted() string {
	token := noValue
	if s.token != nil {
		token = s.token.String()
	}

	return "StaticTokenSource{" + token + "}"
}

// TokenSourceOption configures the [RefreshingTokenSource] which [Client.TokenSource] returns.
type TokenSourceOption func(*tokenSourceOptions)

type tokenSourceOptions struct {
	onRefresh func(context.Context, *Result) error
	margin    time.Duration
}

// OnRefresh sets a function which saves each new result of a refresh before its token is returned, so that a rotated
// refresh token is not lost. The result which it is given is a copy.
//
// When it fails, [RefreshingTokenSource.Token] returns the error, and the source keeps the new result as unsaved. The
// next call runs the function again before it returns a token.
//
// When the session which the tokens belong to has ended, the function must not store the result again. It returns an
// error, and revokes the refresh token of the result with [Client.Revoke], as the server may have just issued it. Each
// call of Token then fails, and nothing more is refreshed. When it returns nil instead, the source goes on giving out
// and refreshing the tokens of a login which has ended.
//
// The function is given a context which ends after 30 seconds, and it must honor it. It must not call Token of the same
// source, which would wait for itself. A call may overlap with an earlier call which ignored its context.
func OnRefresh(fn func(ctx context.Context, result *Result) error) TokenSourceOption {
	return func(o *tokenSourceOptions) {
		o.onRefresh = fn
	}
}

// WithRefreshMargin sets how long before its expiry an access token is refreshed. The default is 10 seconds, and a
// negative margin is the same as zero. A margin longer than the lifetime of the access token refreshes on every call.
//
// A refresh which fails is not tried again within the margin: the access token is returned until it expires, so the
// failure is not visible before then, except as [RefreshingTokenSource.Token] says.
func WithRefreshMargin(margin time.Duration) TokenSourceOption {
	return func(o *tokenSourceOptions) {
		o.margin = max(margin, 0)
	}
}

// RefreshingTokenSource is a [TokenSource] which refreshes the tokens of a [Result] shortly before the access token
// expires. It is safe for concurrent use. Sharing refreshes between processes is the responsibility of the caller.
type RefreshingTokenSource struct {
	client    *Client
	onRefresh func(context.Context, *Result) error
	margin    time.Duration
	flight    flight[*Token]

	mu sync.Mutex

	result *Result

	unsaved bool

	failed bool

	rejected error

	ended error
}

// TokenSource returns a source of the tokens of a copy of the result. A nil result, or one which has another version or
// is not of this client and issuer, or has a 'DPoP' token without its thumbprint, gives [ErrResultInvalid] from
// [RefreshingTokenSource.Token].
//
// The Transport of Config.HTTPClient must honor the context of a request. One which does not can leave a refresh open
// after the source has given up on it, and a later call can then send the same refresh token.
func (c *Client) TokenSource(result *Result, opts ...TokenSourceOption) *RefreshingTokenSource {
	options := &tokenSourceOptions{margin: defaultRefreshMargin}

	for _, opt := range opts {
		opt(options)
	}

	source := &RefreshingTokenSource{client: c, onRefresh: options.onRefresh, margin: options.margin, result: result.clone()}
	source.flight.timeout = tokenSourceTimeout

	return source
}

// Token implements [TokenSource]. The access token is refreshed when it is empty, or when its expiry is known and is
// within the margin. One refresh runs at a time, and its outcome is shared by every caller which waits for it. A caller
// whose ctx ends returns early, and the refresh continues, so that a rotated refresh token is not lost.
//
// A result which is not one of this client, as [Client.TokenSource] describes, is [ErrResultInvalid]. Its access token is
// not returned even when it has not expired, and no request is made.
//
// Warning: when a refresh fails and the current access token has not expired, that token is returned and the failure is
// not visible until the token expires. The same refresh token may be spent, and a server which rotates them can revoke
// the grant when it is sent twice, so it is not sent again before then. This holds for every other failure, also one which
// sent nothing, such as that of a key which could not be obtained.
//
// The exceptions are [ErrAuthenticationChanged] and [ErrAuthenticationUnmet], after which the end user has to sign in again.
// They are returned at once, by this call and each later one, and nothing more is sent. The caller must delete the stored
// [Result], as a new source of it would send the refresh token again.
//
// A refresh has 30 seconds for all of its requests. A slow server can use them up with [ClientSecretTryBoth] and DPoP
// nonces, which together may need four requests for one refresh, and a rotated refresh token may then be lost.
//
// Once the access token has expired, or when there is none, each call tries again and returns the error of
// [Client.Refresh], such as [ErrRefreshTokenMissing]. The exception is a [ServerError] with the code invalid_grant: that
// refresh token is never sent again, and the calls return the same error.
//
// A failure of the function of [OnRefresh] is always reported.
func (s *RefreshingTokenSource) Token(ctx context.Context) (*Token, error) {
	var result *Result
	if s != nil {
		result, _ = s.load()
	}

	if result == nil {
		return nil, fmt.Errorf("%w: there is none", ErrResultInvalid)
	}

	// The access token is not returned either when Refresh would refuse the result.
	if err := s.client.checkResult(result); err != nil {
		return nil, err
	}

	token, err := s.flight.do(ctx, s.current, s.update, nil)

	// A call which did not complete is a failed refresh, unless it leaves a result to be saved.
	if errors.Is(err, errFlightAborted) {
		if result, unsaved := s.load(); !unsaved && s.unexpired(&result.Token) {
			token, err = &result.Token, nil
		}
	}

	if err != nil {
		return nil, err
	}

	return token.clone(), nil
}

// Result returns a copy of the newest result, whether or not it has been saved.
func (s *RefreshingTokenSource) Result() *Result {
	if s == nil {
		return nil
	}

	result, _ := s.load()

	return result.clone()
}

// Format implements [fmt.Formatter], so that no verb prints the tokens, nonce or claims.
func (s *RefreshingTokenSource) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, s.redacted())
}

// LogValue implements [slog.LogValuer].
func (s *RefreshingTokenSource) LogValue() slog.Value {
	return slog.StringValue(s.redacted())
}

func (s *RefreshingTokenSource) redacted() string {
	result, unsaved := s.load()
	if result == nil {
		return "RefreshingTokenSource{none}"
	}

	return "RefreshingTokenSource{" + result.String() + ", unsaved: " + strconv.FormatBool(unsaved) + "}"
}

func (s *RefreshingTokenSource) load() (result *Result, unsaved bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.result, s.unsaved
}

func (s *RefreshingTokenSource) current() (*Token, bool) {
	result, unsaved := s.load()
	if unsaved || s.needsRefresh(&result.Token) {
		return nil, false
	}

	return &result.Token, true
}

func (s *RefreshingTokenSource) update(ctx context.Context) (*Token, error) {
	for {
		result, unsaved := s.load()

		if unsaved {
			if err := s.save(ctx, result); err != nil {
				return nil, err
			}
		}

		if !s.needsRefresh(&result.Token) {
			return &result.Token, nil
		}

		// A refresh which the call would not outlast is not started, as the next call could send the same token while it is
		// still open. The deadline of a context is of the system clock, not of Config.Clock.
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < flightTimeout {
			if s.unexpired(&result.Token) {
				return &result.Token, nil
			}

			return nil, fmt.Errorf("too little time remains to refresh: %w", context.DeadlineExceeded)
		}

		// The clock is read first, as it is supplied by the caller and must not run with the lock held.
		switch decision, rejected := s.begin(result, s.client.config.Clock()); decision {
		case beginSuperseded:
			continue
		case beginKeepToken:
			return &result.Token, nil
		case beginRejected:
			return nil, rejected
		default:
			return s.refresh(ctx, result)
		}
	}
}

func (s *RefreshingTokenSource) refresh(ctx context.Context, from *Result) (*Token, error) {
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
	defer cancel()

	refreshed, err := s.client.Refresh(refreshCtx, from)
	if err != nil {
		return s.fallback(ctx, from, err)
	}

	latest, unsaved := s.store(from, refreshed)

	if unsaved {
		if err = s.save(ctx, latest); err != nil {
			return nil, err
		}
	}

	return &latest.Token, nil
}

func (s *RefreshingTokenSource) fallback(ctx context.Context, from *Result, err error) (*Token, error) {
	latest, unsaved := s.reject(from, err)

	if unsaved {
		if saveErr := s.save(ctx, latest); saveErr != nil {
			return nil, saveErr
		}
	}

	if s.unexpired(&latest.Token) && (latest != from || !endsAuthentication(err)) {
		return &latest.Token, nil
	}

	return nil, err
}

type beginDecision int

const (
	beginRefresh beginDecision = iota

	beginSuperseded

	beginKeepToken

	beginRejected
)

func (s *RefreshingTokenSource) begin(from *Result, now time.Time) (decision beginDecision, rejected error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.result != from:
		return beginSuperseded, nil
	case s.ended != nil:
		return beginRejected, s.ended
	case s.failed && unexpiredAt(&from.Token, now):
		return beginKeepToken, nil
	case s.rejected != nil:
		return beginRejected, s.rejected
	}

	s.failed = true

	return beginRefresh, nil
}

func endsAuthentication(err error) bool {
	return errors.Is(err, ErrAuthenticationChanged) || errors.Is(err, ErrAuthenticationUnmet)
}

func (s *RefreshingTokenSource) reject(from *Result, err error) (latest *Result, unsaved bool) {
	var serverError *ServerError

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case s.result != from:
	case endsAuthentication(err):
		s.ended = err
	case errors.As(err, &serverError) && serverError.Code == errorInvalidGrant:
		s.rejected = err
	}

	return s.result, s.unsaved
}

func (s *RefreshingTokenSource) store(from, refreshed *Result) (latest *Result, unsaved bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.result == from {
		s.result, s.unsaved = refreshed, s.onRefresh != nil
		s.failed, s.rejected, s.ended = false, nil, nil
	}

	return s.result, s.unsaved
}

func (s *RefreshingTokenSource) save(ctx context.Context, result *Result) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// The time limit is its own, not what remains of that of an earlier step.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
	defer cancel()

	if err := s.onRefresh(ctx, result.clone()); err != nil {
		return fmt.Errorf("failed to save the refreshed result: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.result == result {
		s.unsaved = false
	}

	return nil
}

func (s *RefreshingTokenSource) needsRefresh(token *Token) bool {
	return needsRenewal(token, s.client.config.Clock(), s.margin)
}

func needsRenewal(token *Token, now time.Time, margin time.Duration) bool {
	return token.AccessToken == "" || (!token.Expiry.IsZero() && !now.Add(margin).Before(token.Expiry))
}

func (s *RefreshingTokenSource) unexpired(token *Token) bool {
	return unexpiredAt(token, s.client.config.Clock())
}

func unexpiredAt(token *Token, now time.Time) bool {
	return token.AccessToken != "" && (token.Expiry.IsZero() || now.Before(token.Expiry))
}
