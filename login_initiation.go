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

// LoginInitiation is a request of a third party, such as the server itself, that the application starts a login, OpenID
// Connect Core 1.0 Section 4. Nothing in it is verified, as anyone can send one.
type LoginInitiation struct {
	// Issuer is the 'iss' parameter, the issuer identifier of the server to sign in with. It is never empty. It must equal
	// the [Config.Issuer] of a client which the application already has, which also shows that it is a URL which uses
	// https, and must never be used to make one.
	Issuer string

	// LoginHint is the 'login_hint' parameter for [WithLoginHint], and is empty when there is none.
	LoginHint string

	// TargetLinkURI is the 'target_link_uri' parameter, the URL to redirect the browser to after the login, and is empty
	// when there is none. The application must verify that it is one of its own, else it redirects to wherever the third
	// party wants.
	TargetLinkURI string
}

// Format implements [fmt.Formatter], writing the output of [LoginInitiation.String] for every verb, so that no verb
// prints the hint or the target.
func (i LoginInitiation) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, i.String())
}

// LogValue implements [slog.LogValuer] with the output of [LoginInitiation.String]. A JSON handler would otherwise
// write every field.
func (i LoginInitiation) LogValue() slog.Value {
	return slog.StringValue(i.String())
}

// String implements [fmt.Stringer]. It has only the issuer, as the hint may be an email address or a phone number.
func (i LoginInitiation) String() string {
	return "LoginInitiation{iss: " + SanitizeServerText(i.Issuer) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [LoginInitiation.String].
func (i LoginInitiation) GoString() string {
	return i.String()
}

// LoginInitiationFromRequest returns the parameters of a request to the login initiation endpoint of the application,
// which is registered at the server as the 'initiate_login_uri'. Only the query of a GET is read, and only the body of a
// POST, which must have the content type 'application/x-www-form-urlencoded' and may be at most 64 KiB. The 'iss'
// parameter is required, and none of the three may be repeated. Every other parameter is ignored.
//
// Every failure is [ErrLoginInitiationInvalid], for which the answer is 400. A body which is too large is also
// [ErrResponseTooLarge]. As with [CallbackParameters], nothing must have read the body before.
//
// The section "Logins which a third party starts" of the package documentation says what the application must do with
// the result.
func LoginInitiationFromRequest(r *http.Request) (LoginInitiation, error) {
	encoded, err := readLoginInitiation(r)
	if err != nil {
		return LoginInitiation{}, err
	}

	// The error is not included as it may quote a parameter.
	parameters, err := url.ParseQuery(encoded)
	if err != nil {
		return LoginInitiation{}, fmt.Errorf("%w: the request cannot be parsed", ErrLoginInitiationInvalid)
	}

	return LoginInitiationFromValues(parameters)
}

// LoginInitiationFromValues is [LoginInitiationFromRequest] for an application whose requests are not a [http.Request],
// such as one which uses fasthttp. The parameters are those of the query of a GET, or those of the body of a POST, never
// both, with every repetition.
//
// The caller makes the other checks itself: the method, the content type of a POST, which must be
// 'application/x-www-form-urlencoded', and a limit on the size. [url.ParseQuery] of a copy of the raw query or body refuses
// what is malformed, which the parser of another server may accept.
func LoginInitiationFromValues(parameters url.Values) (LoginInitiation, error) {
	for _, name := range loginInitiationParameters {
		if len(parameters[name]) > 1 {
			return LoginInitiation{}, fmt.Errorf("%w: %w: %s", ErrLoginInitiationInvalid, ErrParameterRepeated, name)
		}
	}

	initiation := LoginInitiation{
		Issuer:        parameters.Get(paramIssuer),
		LoginHint:     parameters.Get(paramLoginHint),
		TargetLinkURI: parameters.Get(paramTargetLinkURI),
	}

	// OpenID Connect Core 1.0 Section 4: a request without the required 'iss' parameter is refused.
	if initiation.Issuer == "" {
		return LoginInitiation{}, fmt.Errorf("%w: the request must have the %s parameter", ErrLoginInitiationInvalid, paramIssuer)
	}

	return initiation, nil
}

func readLoginInitiation(r *http.Request) (string, error) {
	switch {
	// OpenID Connect Core 1.0 Section 4: the request may use GET or POST.
	case r.Method == http.MethodGet:
		return r.URL.RawQuery, nil
	case r.Method != http.MethodPost:
		return "", fmt.Errorf("%w: the method of the request must be GET or POST", ErrLoginInitiationInvalid)
	case !isForm(r):
		return "", fmt.Errorf("%w: the content type of the request must be %s", ErrLoginInitiationInvalid, contentTypeForm)
	}

	body, err := readFormBody(r)

	switch {
	case err != nil:
		return "", fmt.Errorf("%w: the request cannot be read: %w", ErrLoginInitiationInvalid, err)
	case int64(len(body)) > limitCallback:
		return "", fmt.Errorf("%w: %w: the limit is %d bytes", ErrLoginInitiationInvalid, ErrResponseTooLarge, limitCallback)
	}

	return string(body), nil
}
