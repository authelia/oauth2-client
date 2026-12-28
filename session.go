// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// SessionCheck is what a page of the application needs to ask the server whether the end user is still signed in there,
// OpenID Connect Session Management 1.0. It has no secret, and its JSON form is for the script of that page.
type SessionCheck struct {
	// IframeURL is the page of the server to load in a hidden frame, the 'check_session_iframe' of its metadata. Messages
	// are only sent to its origin, and only accepted from it, which in a browser is 'new URL(iframe_url).origin'.
	IframeURL string `json:"iframe_url"`

	// Message is what to send to the frame with 'postMessage': the client ID, a space and the session state. The answer is
	// the text 'unchanged', 'changed' or 'error'.
	Message string `json:"message"`
}

// SessionCheck returns what a page of the application needs to ask the server whether the end user is still signed in
// there. The session state is Result.SessionState of the login, which is all that an application needs to store for this. The
// section "Watching the session at the server" of the package documentation says how to use it.
//
// It is [ErrSessionStateInvalid] when the session state is empty, as the server sent none with the login, or has a space,
// [ErrEndpointMissing] when the metadata of the server has no 'check_session_iframe', and [ErrURLInsecure] when that is not
// secure. An application then does without, as few servers support this. It sends nothing but the discovery.
//
// The session state must be from a login with this client. That of another is not noticed here, and the server then answers
// 'changed'.
func (c *Client) SessionCheck(ctx context.Context, sessionState string) (*SessionCheck, error) {
	// OpenID Connect Session Management 1.0 Section 4: a session state which is not valid is not used.
	if sessionState == "" || strings.Contains(sessionState, " ") {
		return nil, ErrSessionStateInvalid
	}

	resolved, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}

	iframe := resolved.metadata.CheckSessionIframe
	if iframe == "" {
		return nil, fmt.Errorf("%w: there is no %s", ErrEndpointMissing, metadataCheckSessionIframe)
	}

	// OpenID Connect Session Management 1.0 Section 3.3: the URL of the frame of the server must use the https scheme.
	if err = checkURL(metadataCheckSessionIframe, iframe, c.config.AllowInsecureLoopback); err != nil {
		return nil, err
	}

	// OpenID Connect Session Management 1.0 Section 3.1: the message is the client ID, a space and the session state.
	return &SessionCheck{IframeURL: iframe, Message: c.config.ClientID + " " + sessionState}, nil
}

func readSessionState(parameters url.Values) string {
	values := parameters[paramSessionState]
	// OpenID Connect Session Management 1.0 Section 2: a session state must not have a space, and one which does is not
	// used.
	if len(values) != 1 || strings.Contains(values[0], " ") {
		return ""
	}

	return values[0]
}
