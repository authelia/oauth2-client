// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
)

// Clients finds the [Client] which a response or a Logout Token is for, in an application which has several. It is optional:
// an application with one [Client] does not need it, and each [Client] can still be used by itself. It is safe for
// concurrent use.
//
// It has clients and not their configurations, as a [Client] keeps the metadata and keys of its server, and without a
// [Config.LogoutReplay] also the used Logout Tokens. So make each [Client] once and not for every request.
type Clients struct {
	clients map[clientKey]*Client
}

type clientKey struct {
	issuer, clientID string
}

// NewClients returns the [Clients] which has the given ones. A nil [Client], and two with the same [Config.Issuer] and
// [Config.ClientID], are [ErrConfigInvalid].
//
// So are two with the same issuer when the authorization or token endpoint of their [Config.Metadata] differs, also when
// only one of them sets it: they would be for two servers, and the issuer could not tell their responses apart.
//
// When some of them share a redirect URI, set [Config.SharedRedirectURI] of each.
func NewClients(clients ...*Client) (*Clients, error) {
	found := make(map[clientKey]*Client, len(clients))
	issuers := make(map[string]*Client, len(clients))

	for _, client := range clients {
		if client == nil {
			return nil, fmt.Errorf("%w: a client is nil", ErrConfigInvalid)
		}

		key := clientKey{issuer: client.config.Issuer, clientID: client.config.ClientID}

		if _, ok := found[key]; ok {
			return nil, fmt.Errorf("%w: there are two clients with the id %q and the issuer %q", ErrConfigInvalid, key.clientID, key.issuer)
		}

		if other, ok := issuers[key.issuer]; ok && !sameEndpoints(client.config.Metadata, other.config.Metadata) {
			return nil, fmt.Errorf("%w: the clients of the issuer %q must have the same Config.Metadata.AuthorizationEndpoint and Config.Metadata.TokenEndpoint",
				ErrConfigInvalid, key.issuer)
		}

		found[key], issuers[key.issuer] = client, client
	}

	return &Clients{clients: found}, nil
}

func sameEndpoints(a, b Metadata) bool {
	// RFC 9207 Section 4: an issuer is that of only one server, also when its endpoints are configured.
	return a.AuthorizationEndpoint == b.AuthorizationEndpoint && a.TokenEndpoint == b.TokenEndpoint
}

// Get returns the [Client] with the issuer and client ID, such as those of a [LogoutState] or a [Result] which the
// application has stored. Both are compared exactly.
func (c *Clients) Get(issuer, clientID string) (client *Client, ok bool) {
	client, ok = c.clients[clientKey{issuer: issuer, clientID: clientID}]

	return client, ok
}

// ForState returns the [Client] which made the state, for [Client.Callback] or [Client.ReadCallback]. The state must come
// from where the application bound it to the browser. It is [ErrStateInvalid] when there is no such client, as when it has
// been removed since. Nothing else of the state is checked, which Callback does.
func (c *Clients) ForState(state State) (*Client, error) {
	// ASVS v5.0.0-10.2.2: the client is that of the request, and never one which the response names.
	// RFC 9700 Section 4.4.2, OAuth 2.1 Section 7.15: the code is only sent to the issuer of the request.
	client, ok := c.Get(state.Issuer, state.ClientID)
	if !ok {
		return nil, fmt.Errorf("%w: there is no client with its issuer and client id", ErrStateInvalid)
	}

	return client, nil
}

// ForLogoutToken returns the [Client] which a Logout Token claims to be for, by [UnverifiedLogoutTokenTarget]. The token is
// not verified, so do nothing with the result but call [Client.BackChannelLogout] with the same token.
//
// It is [ErrLogoutTokenInvalid], for which the answer is 400, when no client has the issuer and an audience of the token,
// when several do, and when the token is encrypted. A client with a [Config.IDTokenEncryption] needs a back-channel logout
// URI of its own.
func (c *Clients) ForLogoutToken(raw string) (*Client, error) {
	issuer, audience, err := UnverifiedLogoutTokenTarget(raw)
	if err != nil {
		return nil, err
	}

	var found *Client

	for _, clientID := range audience {
		client, ok := c.Get(issuer, clientID)

		switch {
		case !ok || client == found:
			continue
		case found != nil:
			return nil, fmt.Errorf("%w: it is for several clients", ErrLogoutTokenInvalid)
		}

		found = client
	}

	if found == nil {
		return nil, fmt.Errorf("%w: there is no client with its issuer and audience", ErrLogoutTokenInvalid)
	}

	return found, nil
}

// BackChannelLogout is [Client.BackChannelLogout] of the client which [Clients.ForLogoutToken] returns, for clients which
// share one back-channel logout URI. That client verifies the token before end is called.
func (c *Clients) BackChannelLogout(ctx context.Context, raw string, end func(ctx context.Context, token LogoutToken) error, opts ...BackChannelLogoutOption) error {
	client, err := c.ForLogoutToken(raw)
	if err != nil {
		return err
	}

	return client.BackChannelLogout(ctx, raw, end, opts...)
}
