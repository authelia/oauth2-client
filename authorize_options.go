// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// AuthorizeOption changes one authorization request of [Client.Authorize]. An option whose value has no elements, or only
// empty strings, means that nothing is sent. For one parameter the last option wins, except that resources accumulate.
type AuthorizeOption interface {
	applyAuthorize(o *authorizeOptions) error
}

type authorizeOption func(*authorizeOptions) error

func (f authorizeOption) applyAuthorize(o *authorizeOptions) error {
	return f(o)
}

type authorizeOptions struct {
	authentication
	access

	par bool

	responseMode ResponseMode

	responseModeGiven bool

	responseType string
}

func newAuthorizeOptions(config Config, redirectURI string, opts []AuthorizeOption) (*authorizeOptions, error) {
	options := &authorizeOptions{
		parameters: map[string]string{},

		scopes:       slices.Clone(config.Scopes),
		responseMode: config.ResponseMode,
	}

	for _, opt := range opts {
		if err := opt.applyAuthorize(options); err != nil {
			return nil, err
		}
	}

	if err := options.settleFlow(config, redirectURI); err != nil {
		return nil, err
	}

	// Only a signed response is encrypted, so in another mode the encryption would be missing without a word.
	if config.AuthorizationEncryption.Alg != "" && !options.responseMode.signed() {
		return nil, fmt.Errorf("%w: Config.AuthorizationEncryption needs a signed response mode, set Config.ResponseMode or WithResponseMode to one such as %s",
			ErrOptionInvalid, ResponseModeQueryJWT)
	}

	if config.RequestObjects != nil {
		if err := checkRequestObjectOptions(redirectURI, options); err != nil {
			return nil, err
		}
	}

	if err := options.settle(config.Issuer, options.openID()); err != nil {
		return nil, err
	}

	// OpenID Connect Core 1.0 Section 5.5: the claims of the UserInfo endpoint need an access token, which this response
	// type does not give.
	if options.responseType == string(ImplicitIDToken) && len(options.requested.UserInfo) > 0 {
		return nil, fmt.Errorf("%w: the %s parameter requests claims of the userinfo endpoint, and this flow gives no access token", ErrOptionInvalid, paramClaims)
	}

	return options, nil
}

func checkRequestObjectOptions(redirectURI string, options *authorizeOptions) error {
	// JSON cannot carry text which is not UTF-8, and the encoder quotes it in its error.
	text := slices.Concat([]string{redirectURI}, options.scopes, options.resources, options.requiredACR)
	for name, value := range options.parameters {
		text = append(text, name, value)
	}

	if slices.ContainsFunc(text, func(value string) bool { return !utf8.ValidString(value) }) {
		return fmt.Errorf("%w: with request objects the redirect uri, scopes, resources, acr values and parameters must be valid utf-8", ErrOptionInvalid)
	}

	// A server which reads claims without their case would take 'Sub' as 'sub'.
	for _, reserved := range slices.Concat(requestObjectParameterNames, reservedParameters) {
		for name := range options.parameters {
			if strings.EqualFold(name, reserved) {
				return fmt.Errorf("%w: the %s parameter cannot be set with request objects, in any case", ErrOptionInvalid, reserved)
			}
		}
	}

	return nil
}

func (o *authorizeOptions) openID() bool {
	return slices.Contains(o.scopes, ScopeOpenID)
}

func (o *authorizeOptions) set(name, value string) error {
	if name == paramResponseMode {
		return o.setResponseMode(ResponseMode(value))
	}

	return o.access.set(o.parameters, reservedParameters, name, value)
}

func (o *authorizeOptions) setResponseMode(mode ResponseMode) error {
	o.responseModeGiven = mode != ""

	switch {
	case mode == "":
		// The parameter is not sent, so the server uses the query response mode.
		o.responseMode = ResponseModeQuery
	case mode.supported():
		o.responseMode = mode
	default:
		return fmt.Errorf("%w: the %s parameter is not a supported response mode", ErrOptionInvalid, paramResponseMode)
	}

	return nil
}

func isAbsoluteURI(value string) bool {
	parsed, err := url.Parse(value)

	return err == nil && parsed.IsAbs() && !strings.Contains(value, "#")
}

func splitScopes(values []string) []string {
	scopes := strings.Fields(strings.Join(values, " "))
	if len(scopes) == 0 {
		return nil
	}

	return scopes
}

func compact(values []string) []string {
	var compacted []string

	for _, value := range values {
		if value != "" {
			compacted = append(compacted, value)
		}
	}

	return compacted
}

func listOption(name string, values []string) AuthorizeOption {
	value := strings.Join(compact(values), " ")

	return authorizeOption(func(o *authorizeOptions) error {
		return o.set(name, value)
	})
}

// Prompt is a value of the 'prompt' parameter, see [WithPrompt].
type Prompt string

const (
	// PromptNone has the server show nothing. It returns an error, such as 'login_required', when it would have to. It cannot
	// be given with another.
	PromptNone Prompt = "none"

	// PromptLogin asks the server to authenticate the end user again. With the 'openid' scope, an ID Token whose 'auth_time'
	// claim is from before the request is [ErrAuthenticationTooOld], unless [Config.AllowIgnoredLoginPrompt] is set. A server
	// need not send the claim, and without it nothing shows whether the server did as it was asked: Result.AuthTime is then
	// nil. [WithMaxAge] of 0 asks for the same and also requires the claim.
	PromptLogin Prompt = "login"

	// PromptConsent asks the server for the consent of the end user.
	PromptConsent Prompt = "consent"

	// PromptSelectAccount asks the server to have the end user select an account.
	PromptSelectAccount Prompt = "select_account"

	// PromptCreate asks the server to show the creation of an account instead of the login, Initiating User Registration via
	// OpenID Connect 1.0, which recommends that it is not given with another. A server which supports it lists it in
	// Metadata.PromptValuesSupported. The end user may still sign in with an account which exists. It requires the 'openid'
	// scope, else it is [ErrOptionInvalid].
	PromptCreate Prompt = "create"
)

// WithPrompt sets the 'prompt' parameter, which says what the server shows the end user. Only the constants of this package
// are accepted, and [PromptNone] only by itself. [WithParameter] sends a value which a server has added.
//
// A value which the metadata does not list in 'prompt_values_supported' is [ErrMetadataUnsupported], as the server should
// refuse it, also one of [WithParameter]. An empty list in Config.Metadata.PromptValuesSupported turns this check off.
func WithPrompt(values ...Prompt) AuthorizeOption {
	names := make([]string, len(values))
	for i, value := range values {
		names[i] = string(value)
	}

	names = compact(names)

	return authorizeOption(func(o *authorizeOptions) error {
		for _, name := range names {
			if !slices.Contains(prompts, Prompt(name)) {
				return fmt.Errorf("%w: a value of the %s parameter is not supported, use WithParameter to send another", ErrOptionInvalid, paramPrompt)
			}
		}

		// OpenID Connect Core 1.0 Section 3.1.2.1: the prompt value 'none' is refused together with another.
		if len(names) > 1 && slices.Contains(names, string(PromptNone)) {
			return fmt.Errorf("%w: the %s parameter cannot have none with another value", ErrOptionInvalid, paramPrompt)
		}

		return o.set(paramPrompt, strings.Join(names, " "))
	})
}

// WithLoginHint sets the 'login_hint' parameter, which tells the server who is expected to sign in. Someone else may do so:
// [WithIDTokenHint], or [WithClaims] with the value of 'sub', requires an end user who is already known.
func WithLoginHint(hint string) AuthorizeOption {
	return listOption(paramLoginHint, []string{hint})
}

// WithResponseMode requests this response mode instead of [Config.ResponseMode]. With [Config.AuthorizationEncryption]
// it must be a signed one, such as [ResponseModeQueryJWT]. [WithImplicitFlow] and [WithHybridFlow] need a form post
// or [ResponseModeFragment].
func WithResponseMode(mode ResponseMode) AuthorizeOption {
	return authorizeOption(func(o *authorizeOptions) error {
		return o.set(paramResponseMode, string(mode))
	})
}

// WithPAR sends the request as a pushed authorization request, as defined by RFC 9126.
func WithPAR() AuthorizeOption {
	return authorizeOption(func(o *authorizeOptions) error {
		o.par = true

		return nil
	})
}
