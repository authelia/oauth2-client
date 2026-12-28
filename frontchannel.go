// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
)

// FrontChannelLogout is a request of a server that the application logs the end user out, OpenID Connect Front-Channel
// Logout 1.0 Section 2, which their browser sends from a frame in a page of the server. Nothing in it is verified, as
// anyone can send one or put the URL in a page.
type FrontChannelLogout struct {
	// Issuer is the 'iss' parameter, the issuer identifier of the server. A SessionID is unique only within it.
	Issuer string

	// SessionID is the 'sid' parameter, the 'sid' claim of the ID Token of the session to end. Both fields are empty when
	// the server sent neither, and neither is empty otherwise.
	SessionID string
}

// Format implements [fmt.Formatter], writing the output of [FrontChannelLogout.String] for every verb, so that no verb
// prints the session ID.
func (l FrontChannelLogout) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, l.String())
}

// LogValue implements [slog.LogValuer] with the output of [FrontChannelLogout.String]. A JSON handler would otherwise
// write every field.
func (l FrontChannelLogout) LogValue() slog.Value {
	return slog.StringValue(l.String())
}

// String implements [fmt.Stringer]. It has only the issuer, as whoever has the session ID can end the session.
func (l FrontChannelLogout) String() string {
	return "FrontChannelLogout{iss: " + SanitizeServerText(l.Issuer) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [FrontChannelLogout.String].
func (l FrontChannelLogout) GoString() string {
	return l.String()
}

// FrontChannelLogoutFromRequest returns the parameters of a request to the front-channel logout endpoint of the
// application, which is registered at the server as the 'frontchannel_logout_uri'. The request must be a GET, and only
// its query is read, as [FrontChannelLogoutFromValues] says.
//
// Every failure is [ErrFrontChannelLogoutInvalid], for which the answer is 400.
//
// The section "Being signed out in the browser" of the package documentation says what the application must do with the
// result.
func FrontChannelLogoutFromRequest(r *http.Request) (FrontChannelLogout, error) {
	if r.Method != http.MethodGet {
		return FrontChannelLogout{}, fmt.Errorf("%w: the method of the request must be GET", ErrFrontChannelLogoutInvalid)
	}

	// The error is not included as it may quote a parameter.
	parameters, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return FrontChannelLogout{}, fmt.Errorf("%w: the request cannot be parsed", ErrFrontChannelLogoutInvalid)
	}

	return FrontChannelLogoutFromValues(parameters)
}

// FrontChannelLogoutFromValues is [FrontChannelLogoutFromRequest] for an application whose requests are not a
// [http.Request], such as one which uses fasthttp. The parameters are those of the query of a GET, with every
// repetition, and the caller checks the method.
//
// A request has both 'iss' and 'sid' or neither, and neither may be repeated, else the error is
// [ErrFrontChannelLogoutInvalid]. An empty parameter is treated as an absent one. Every other parameter is ignored, as the
// registered URI may have its own.
func FrontChannelLogoutFromValues(parameters url.Values) (FrontChannelLogout, error) {
	for _, name := range frontChannelLogoutParameters {
		if len(parameters[name]) > 1 {
			return FrontChannelLogout{}, fmt.Errorf("%w: %w: %s", ErrFrontChannelLogoutInvalid, ErrParameterRepeated, name)
		}
	}

	logout := FrontChannelLogout{Issuer: parameters.Get(paramIssuer), SessionID: parameters.Get(paramSessionID)}

	// OpenID Connect Front-Channel Logout 1.0 Section 2: if either of 'iss' and 'sid' is included, both must be.
	if (logout.Issuer == "") != (logout.SessionID == "") {
		return FrontChannelLogout{}, fmt.Errorf("%w: the request must have both the %s and %s parameters or neither",
			ErrFrontChannelLogoutInvalid, paramIssuer, paramSessionID)
	}

	return logout, nil
}
