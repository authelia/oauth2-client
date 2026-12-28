// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
)

// AuthorizationResponse is an authorization response which [Client.ReadCallback] or [Client.ReadCallbackValues] has
// read, and which has not been matched with a request. The caller finds the [State] of the request with
// [AuthorizationResponse.State], and gives it to [AuthorizationResponse.Exchange]. It cannot be stored.
type AuthorizationResponse struct {
	client *Client

	delivery ResponseMode

	signed bool

	parameters url.Values
}

// ReadCallback reads the authorization response of a request to the redirect URI, as [CallbackParameters] does, and
// then does what [Client.ReadCallbackValues] does with the context of the request.
func (c *Client) ReadCallback(r *http.Request) (*AuthorizationResponse, error) {
	mode, parameters, err := CallbackParameters(r)
	if err != nil {
		return nil, err
	}

	return c.ReadCallbackValues(r.Context(), mode, parameters)
}

// ReadCallbackValues reads the parameters of an authorization response, for an application whose requests are not a
// [http.Request], such as one which uses fasthttp. The mode is the way they were delivered: [ResponseModeQuery] with
// the parameters of the query of a GET, [ResponseModeFormPost] with those of the body of a POST, or [ResponseModeFragment]
// with those of [CallbackFragment], else [ErrResponseModeMismatch]. They must not be merged, and the values must have every repetition of a parameter.
//
// For a query or form the caller makes the checks of [CallbackParameters] itself: the method, the content type of a POST, which must be
// 'application/x-www-form-urlencoded', and a limit on the size. [url.ParseQuery] of a copy of the raw query or body
// refuses what is malformed, which the parser of another server may accept.
//
// It is for an application which finds the [State] by the 'state' parameter. A response with a 'response' parameter is
// a signed one, which is decrypted and verified here with the checks of steps 3 to 7 of Callback, and only the
// parameters inside it are used. This is so even when the request did not ask for a signed one, as that is not yet
// known, so an unsigned response with such a parameter is refused here, where Callback ignores the parameter. Any other
// one is not verified, so nothing is known of who sent it. Anyone can send either, so limit the rate of the endpoint,
// see the section about the state of a flow in the package documentation. A repeated parameter is
// [ErrParameterRepeated], and a response without a state is [ErrStateMismatch]. An error of the authorization server is
// returned by [AuthorizationResponse.Exchange].
//
// The client must be known before the response is read. When clients share a redirect URI, find the State by what is
// bound to the browser alone, and use Callback.
func (c *Client) ReadCallbackValues(ctx context.Context, mode ResponseMode, parameters url.Values) (*AuthorizationResponse, error) {
	if mode != ResponseModeQuery && mode != ResponseModeFormPost && mode != ResponseModeFragment {
		return nil, ErrResponseModeMismatch
	}

	response := &AuthorizationResponse{client: c, delivery: mode, parameters: url.Values{}}

	// Repeated empty ones are refused with the other repetitions.
	if response.signed = parameters.Get(paramResponse) != ""; response.signed {
		var err error

		if parameters, err = c.openAuthorizationResponse(ctx, "", parameters); err != nil {
			return nil, err
		}
	}

	if err := checkSingleParameters(parameters); err != nil {
		return nil, err
	}

	// OAuth 2.0 Form Post Response Mode 1.0 Section 2: other fields of the form, such as a submit control, are ignored.
	// OAuth 2.0 Section 4.1.2, OAuth 2.1 Section 4.1.2: a parameter which is not known is ignored.
	for _, name := range slices.Concat(singleParameters, answerParameters) {
		if values, ok := parameters[name]; ok {
			response.parameters[name] = slices.Clone(values)
		}
	}

	if values, ok := parameters[paramSessionState]; ok {
		response.parameters[paramSessionState] = slices.Clone(values)
	}

	if response.State() == "" {
		return nil, fmt.Errorf("%w: the authorization response has no state", ErrStateMismatch)
	}

	return response, nil
}

// State returns the 'state' parameter, which is State.State of the request which this may be the response to. It is
// only a key to find that [State] with.
//
// Warning: anyone can start a login and send its response, with a state which is valid, to the browser of another
// person, who would then be signed in to the wrong account. So the value alone must not find a State: look only among
// those which are bound to the browser which made this request, for example by a cookie. The value may be any text, so
// do not log it, or use it in a query or path without escaping it.
func (r *AuthorizationResponse) State() string {
	if r == nil {
		return ""
	}

	return r.parameters.Get(paramState)
}

// Exchange finishes the authorization, as [Client.Callback] does with the same checks, except that those of a signed
// response have already been made. The state must be bound to the browser, see [AuthorizationResponse.State], and must
// be deleted before this call. Call it once, and at once: a second call sends the code again, and the expiry of a
// signed response was checked when it was read. An unsigned response to a request with a signed response mode, or a
// signed one to another request, is [ErrResponseInvalid].
func (r *AuthorizationResponse) Exchange(ctx context.Context, state State, opts ...CallbackOption) (*Result, error) {
	if r == nil || r.client == nil {
		return nil, fmt.Errorf("%w: there is no authorization response", ErrResponseInvalid)
	}

	if err := r.client.checkCallback(state, r.delivery, opts); err != nil {
		return nil, err
	}

	if r.signed != state.ResponseMode.signed() {
		return nil, fmt.Errorf("%w: the %s response mode of the request does not match whether the authorization response is signed",
			ErrResponseInvalid, state.ResponseMode)
	}

	return r.client.finishCallback(ctx, state, r.parameters)
}

// Format implements [fmt.Formatter], so that no verb prints the code or state.
func (AuthorizationResponse) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "AuthorizationResponse{redacted}")
}

// LogValue implements [slog.LogValuer].
func (r AuthorizationResponse) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(r))
}
