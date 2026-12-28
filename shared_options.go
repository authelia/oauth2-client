// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"
)

// AccessOption says what access is requested. It is an option of every operation which requests an access token:
// [Client.Authorize], [Client.DeviceAuthorize], the grants which take a [GrantOption] and [Client.Refresh].
type AccessOption interface {
	AuthorizeOption
	GrantOption
	RefreshOption
}

// ParameterOption sets a parameter of a request. It is an option of what takes an [AccessOption], and of
// [Client.EndSession].
type ParameterOption interface {
	AccessOption
	EndSessionOption
}

// EndUserOption is about the end user who signs in or out. It is an option of [Client.Authorize], [Client.DeviceAuthorize]
// and [Client.EndSession].
type EndUserOption interface {
	AuthenticationOption
	EndSessionOption
}

type access struct {
	scopes    []string
	resources []string
	details   []AuthorizationDetail
}

func (a *access) addResource(resource string) error {
	switch {
	case resource == "":
		return nil
	case !isAbsoluteURI(resource):
		return fmt.Errorf("%w: the %s parameter must be an absolute uri without a fragment", ErrOptionInvalid, paramResource)
	}

	a.resources = append(a.resources, resource)

	return nil
}

func (a *access) addAuthorizationDetails(value string) error {
	details, ok := parseAuthorizationDetails(jsontext.Value(value))
	if !ok || (value != "" && details == nil) {
		return fmt.Errorf("%w: the %s parameter must be a json array of objects with a type", ErrOptionInvalid, paramAuthorizationDetails)
	}

	a.details = append(a.details, details...)

	return nil
}

func (a *access) set(parameters map[string]string, reserved []string, name, value string) error {
	if err := checkParameterName(reserved, name); err != nil {
		return err
	}

	switch name {
	case paramResource:
		return a.addResource(value)
	case paramAuthorizationDetails:
		return a.addAuthorizationDetails(value)
	}

	parameters[name] = value

	return nil
}

func checkParameterName(reserved []string, name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: a parameter must have a name", ErrOptionInvalid)
	// OAuth 2.0 Section 2.3, OAuth 2.1 Section 2.4: a caller cannot add a second client authentication.
	case slices.Contains(reserved, name):
		return fmt.Errorf("%w: the %s parameter cannot be set", ErrOptionInvalid, name)
	}

	return nil
}

type accessOption func(*access) error

func (f accessOption) applyAuthorize(o *authorizeOptions) error {
	return f(&o.access)
}

func (f accessOption) applyGrant(o *grantOptions) error {
	return f(&o.access)
}

func (f accessOption) applyDeviceAuthorize(o *deviceAuthorizeOptions) error {
	return f(&o.access)
}

func (f accessOption) applyRefresh(o *refreshOptions) error {
	return f(&o.access)
}

// WithScopes requests these scopes, such as [ScopeProfile]. Each value may be a space delimited list. Without a scope
// nothing is sent, and the last option wins.
//
// They replace [Config.Scopes], except for [Client.Refresh], where they narrow the access token. A scope which
// was not granted is then refused, see [Config.AllowUngrantedScopes]. Result.Scopes and Result.GrantedScopes are not
// changed, so a later refresh without this option asks for what was originally granted.
func WithScopes(scopes ...string) AccessOption {
	scopes = splitScopes(scopes)

	return accessOption(func(a *access) error {
		a.scopes = slices.Clone(scopes)

		return nil
	})
}

// WithResources adds resource indicators, as defined by RFC 8707. Each must be an absolute URI without a fragment. Empty
// values are ignored, and the resources of several options accumulate.
//
// For [Client.Refresh] they are requested instead of Result.Resources, which is not changed.
func WithResources(resources ...string) AccessOption {
	resources = slices.Clone(resources)

	return accessOption(func(a *access) error {
		for _, resource := range resources {
			if err := a.addResource(resource); err != nil {
				return err
			}
		}

		return nil
	})
}

type parameterOption struct {
	name, value string
}

func (p parameterOption) applyAuthorize(o *authorizeOptions) error {
	return o.set(p.name, p.value)
}

func (p parameterOption) applyGrant(o *grantOptions) error {
	return o.set(o.parameters, reservedGrantParameters, p.name, p.value)
}

func (p parameterOption) applyDeviceAuthorize(o *deviceAuthorizeOptions) error {
	return p.applyGrant(&o.grantOptions)
}

func (p parameterOption) applyRefresh(o *refreshOptions) error {
	return o.set(o.parameters, reservedGrantParameters, p.name, p.value)
}

func (p parameterOption) applyEndSession(o *endSessionOptions) error {
	if err := checkParameterName(reservedLogoutParameters, p.name); err != nil {
		return err
	}

	if p.name == paramIDTokenHint {
		o.idTokenHint = p.value

		return nil
	}

	o.parameters[p.name] = p.value

	return nil
}

// WithParameter sets any other parameter of the request. The last option of a name wins, and an empty value means that the
// parameter is not sent. The names of the typed options of an operation act as those options do, so the value of 'resource'
// is added as [WithResources] does, and that of 'authorization_details', which must be a JSON array, as
// [WithAuthorizationDetails] does.
//
// An empty name is refused, and so are the parameters which the library sets, which carry a credential or whose effect it
// would have to check:
//
//   - [Client.Authorize] refuses 'client_assertion', 'client_assertion_type', 'client_id', 'client_secret',
//     'code_challenge', 'code_challenge_method', 'dpop_jkt', 'nonce', 'redirect_uri', 'request', 'request_uri',
//     'response_type', 'scope' and 'state'.
//   - [Client.DeviceAuthorize], [Client.Refresh] and the other grants refuse 'assertion', 'client_assertion',
//     'client_assertion_type', 'client_id', 'client_secret', 'code', 'code_challenge', 'code_challenge_method',
//     'code_verifier', 'device_code', 'dpop_jkt', 'grant_type', 'nonce', 'password', 'redirect_uri', 'refresh_token',
//     'request', 'request_uri', 'scope', 'token', 'token_type_hint' and 'username'.
//   - [Client.EndSession] refuses 'client_id', 'post_logout_redirect_uri' and 'state'.
//
// [Client.Authorize] and [Client.DeviceAuthorize] check some of them in the ID Token, which no other operation does:
//
//   - 'max_age' as that of [WithMaxAge]. Without the 'openid' scope there is no ID Token, and it is only sent.
//   - 'prompt' when it has 'login', as [PromptLogin] says, and also only with the 'openid' scope.
//   - 'id_token_hint' as that of [WithIDTokenHint].
//   - 'claims', which must be a JSON object, as OpenID Connect Core 1.0 Section 5.5 defines, as [WithClaims] says, which is
//     preferable as it needs no JSON. It is refused when it requests an 'acr' and [WithRequiredACR] is given, or values of
//     'acr' and 'acr_values' is given, as Section 5.5.1.1 does not say what a server does with both.
//
// For [Client.Refresh] it is for this request only, such as an 'audience' for a server which wants it on each refresh. A
// later refresh needs the option again, and a [RefreshingTokenSource] sends none.
//
// With [Config.RequestObjects], [Client.Authorize] also refuses 'iss', 'sub', 'aud', 'exp', 'nbf', 'iat' and 'jti', and all
// of these names in any case, such as 'Sub'. Names and values must be valid UTF-8, as must the redirect URI and what the
// other options give.
func WithParameter(name, value string) ParameterOption {
	return parameterOption{name: name, value: value}
}

type localesOption string

func (l localesOption) applyAuthorize(o *authorizeOptions) error {
	o.parameters[paramUILocales] = string(l)

	return nil
}

func (l localesOption) applyDeviceAuthorize(o *deviceAuthorizeOptions) error {
	o.parameters[paramUILocales] = string(l)

	return nil
}

func (l localesOption) applyEndSession(o *endSessionOptions) error {
	o.parameters[paramUILocales] = string(l)

	return nil
}

// WithUILocales sets the 'ui_locales' parameter to the preferred languages of the end user, in order of preference. The
// device authorization flow has no specification for it, so a server may ignore it there.
func WithUILocales(locales ...string) EndUserOption {
	return localesOption(strings.Join(compact(locales), " "))
}
