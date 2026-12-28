// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuthenticationOption says how the end user is to be authenticated, or what the server is to say of them. It is an option of both [Client.Authorize] and
// [Client.DeviceAuthorize], the flows which have an end user to authenticate.
type AuthenticationOption interface {
	AuthorizeOption
	DeviceAuthorizeOption
}

type authenticationOption func(*authentication) error

func (f authenticationOption) applyAuthorize(o *authorizeOptions) error {
	return f(&o.authentication)
}

func (f authenticationOption) applyDeviceAuthorize(o *deviceAuthorizeOptions) error {
	return f(&o.authentication)
}

// WithACRValues requests these Authentication Context Class References, in order of preference, with the 'acr_values'
// parameter. The server need not satisfy them, and nothing checks them, see [WithRequiredACR]. What the values mean is agreed
// with the server, except for those which are specified, such as [ACRPhishingResistant].
func WithACRValues(values ...string) AuthenticationOption {
	value := strings.Join(compact(values), " ")

	return authenticationOption(func(o *authentication) error {
		o.parameters[paramACRValues] = value

		return nil
	})
}

// WithRequiredACR requires the ID Token to have one of these Authentication Context Class References, else the flow fails
// with [ErrACRUnmet]. Each value, such as [ACRPhishingResistant], may be a space delimited list. It requires the 'openid' scope.
//
// [Client.Authorize] requests them as an Essential Claim with the 'claims' parameter when the metadata has
// 'claims_parameter_supported', as the server must then meet them or fail. Otherwise, and in the device authorization
// flow, they are sent as 'acr_values', which a server may leave unmet. When [WithACRValues] or [WithParameter] gives
// 'acr_values', only that is sent, also when it is empty. The ID Token is checked in every case.
func WithRequiredACR(values ...string) AuthenticationOption {
	// A value with a space can never equal the 'acr' claim, as the space separates the values of 'acr_values'.
	values = splitScopes(values)

	return authenticationOption(func(o *authentication) error {
		o.requiredACR = slices.Clone(values)

		return nil
	})
}

// WithMaxAge requires the end user to have been authenticated no longer ago than age, with the 'max_age' parameter, else
// the flow fails with [ErrAuthenticationTooOld]. The age must be a whole number of seconds from 0 to [math.MaxInt32]. It
// requires the 'openid' scope, as only an ID Token says when that was; without it, [WithParameter] sends 'max_age' to the
// server and nothing checks it.
func WithMaxAge(age time.Duration) AuthenticationOption {
	return authenticationOption(func(o *authentication) error {
		if age%time.Second != 0 {
			return fmt.Errorf("%w: the %s parameter must be a whole number of seconds", ErrOptionInvalid, paramMaxAge)
		}

		o.parameters[paramMaxAge] = strconv.FormatInt(int64(age/time.Second), 10)
		o.checkedMaxAge = true

		return nil
	})
}

type authentication struct {
	parameters map[string]string

	requiredACR []string

	checkedMaxAge bool

	checkedClaims bool

	requested RequestedClaims

	required requirements
}

type requirements struct {
	acr      []string
	maxAge   *int64
	authTime bool
	subject  string

	login bool
}

func (r requirements) any() bool {
	return len(r.acr) > 0 || r.maxAge != nil || r.authTime || r.subject != "" || r.login
}

func (r requirements) valid() bool {
	return r.maxAge == nil || (*r.maxAge >= 0 && *r.maxAge <= math.MaxInt32)
}

func (r requirements) idTokenOptions(options IDTokenOptions, requested time.Time) IDTokenOptions {
	options.RequiredACR, options.RequireAuthTime, options.RequiredSubject = r.acr, r.authTime, r.subject

	if r.maxAge != nil {
		// The claim normally has whole seconds, so the second of the request counts as a whole.
		// ASVS v5.0.0-7.6.1: an authentication which is older than was asked for is refused.
		options.AuthTimeNotBefore = requested.Truncate(time.Second).Add(-time.Duration(*r.maxAge) * time.Second)
	}

	if r.login {
		options.loginRequested = requested.Truncate(time.Second)
	}

	return options
}

func (a *authentication) settle(issuer string, openID bool) error {
	if value := a.parameters[paramMaxAge]; value != "" {
		// The size of 31 bits limits the value to math.MaxInt32, and no sign is accepted.
		seconds, err := strconv.ParseUint(value, 10, 31)
		if err != nil {
			return fmt.Errorf("%w: the %s parameter must be a number of seconds from 0 to 2147483647", ErrOptionInvalid, paramMaxAge)
		}

		a.parameters[paramMaxAge] = strconv.FormatUint(seconds, 10)

		switch {
		case openID:
			a.required.maxAge = new(int64(seconds))
		case a.checkedMaxAge:
			return fmt.Errorf("%w: WithMaxAge requires the openid scope, use WithParameter to send %s without a check", ErrOptionInvalid, paramMaxAge)
		}
	}

	// Without the 'openid' scope there is no ID Token to check, and the parameter is only sent.
	a.required.login = openID && slices.Contains(strings.Fields(a.parameters[paramPrompt]), string(PromptLogin))

	// Initiating User Registration via OpenID Connect 1.0 Section 4.1: the server must not treat this as an OpenID Connect
	// request, so the end user would sign up and not be signed in.
	if !openID && slices.Contains(strings.Fields(a.parameters[paramPrompt]), string(PromptCreate)) {
		return fmt.Errorf("%w: the %s value %s requires the openid scope", ErrOptionInvalid, paramPrompt, PromptCreate)
	}

	if err := a.settleClaims(openID); err != nil {
		return err
	}

	if err := a.settleHint(issuer); err != nil {
		return err
	}

	if len(a.requiredACR) > 0 {
		a.required.acr = a.requiredACR
	}

	if !openID && a.required.any() {
		return fmt.Errorf("%w: a required acr, auth_time or sub requires the openid scope", ErrOptionInvalid)
	}

	return nil
}

type settledClaims struct {
	IDToken struct {
		ACR      *settledClaim[string]         `json:"acr"`
		AuthTime *settledClaim[jsontext.Value] `json:"auth_time"`
		Subject  *settledClaim[string]         `json:"sub"`
	} `json:"id_token"`
}

type settledClaim[T any] struct {
	Essential bool `json:"essential"`
	Value     *T   `json:"value"`
	Values    []T  `json:"values"`
}

func (r *settledClaim[T]) all() []T {
	switch {
	case r == nil:
		return nil
	case r.Value != nil:
		return append([]T{*r.Value}, r.Values...)
	default:
		return r.Values
	}
}

func (a *authentication) settleClaims(openID bool) error {
	value := a.parameters[paramClaims]
	if value == "" {
		return nil
	}

	var request settledClaims

	// The reason is not included as it may quote the value.
	if jsontext.Value(value).Kind() != jsontext.KindBeginObject || json.Unmarshal([]byte(value), &request) != nil {
		return fmt.Errorf("%w: the %s parameter must be a json object of the form of OpenID Connect Core 1.0 Section 5.5", ErrOptionInvalid, paramClaims)
	}

	if a.checkedClaims && !openID {
		return fmt.Errorf("%w: WithClaims requires the openid scope, use WithParameter to send %s without it", ErrOptionInvalid, paramClaims)
	}

	acr, subjects := request.IDToken.ACR, request.IDToken.Subject.all()

	switch {
	case acr != nil && len(a.requiredACR) > 0:
		return fmt.Errorf("%w: the %s parameter requests an acr, which WithRequiredACR does too", ErrOptionInvalid, paramClaims)
	case len(acr.all()) > 0 && a.parameters[paramACRValues] != "":
		// Section 5.5.1.1 leaves the behavior of the server unspecified.
		return fmt.Errorf("%w: the %s parameter requests values of acr, which %s does too", ErrOptionInvalid, paramClaims, paramACRValues)
	// OpenID Connect Core 1.0 Section 5.5.1: only one value of the 'sub' claim can be requested.
	case len(subjects) > 1 || slices.Contains(subjects, ""):
		return fmt.Errorf("%w: the %s parameter must request no more than one sub, which is not empty", ErrOptionInvalid, paramClaims)
	}

	if acr != nil && acr.Essential {
		// OpenID Connect Core 1.0 Section 5.5.1.1: the values of an essential 'acr' request are kept, to check the ID
		// Token against them.
		a.required.acr = acr.all()
	}

	// OpenID Connect Core 1.0 Section 2: an essential request for 'auth_time' makes the claim required in the ID Token.
	a.required.authTime = request.IDToken.AuthTime != nil && request.IDToken.AuthTime.Essential
	a.required.subject = strings.Join(subjects, "")
	a.requested = readRequestedClaims(value)

	return nil
}

func (a *authentication) settleHint(issuer string) error {
	hint := a.parameters[paramIDTokenHint]
	if hint == "" {
		return nil
	}

	subject, err := hintSubject(hint, issuer)
	if err != nil {
		return err
	}

	if a.required.subject != "" && a.required.subject != subject {
		return fmt.Errorf("%w: the %s parameter requests another sub than that of the %s", ErrOptionInvalid, paramClaims, paramIDTokenHint)
	}

	a.required.subject = subject

	return nil
}

func (a *authentication) requestACR(claimsSupported bool) (err error) {
	if _, given := a.parameters[paramACRValues]; given || len(a.requiredACR) == 0 {
		return nil
	}

	if !claimsSupported {
		// OpenID Connect Core 1.0 Section 3.1.2.1: the 'acr_values' are separated by spaces, in order of preference.
		a.parameters[paramACRValues] = strings.Join(a.requiredACR, " ")

		return nil
	}

	a.parameters[paramClaims], err = addEssentialACR(a.parameters[paramClaims], a.requiredACR)

	return err
}

func addEssentialACR(value string, acr []string) (string, error) {
	var (
		members, idToken map[string]jsontext.Value
		err              error
	)

	if value != "" {
		err = json.Unmarshal([]byte(value), &members)
	}

	if len(members[paramIDToken]) > 0 {
		err = errors.Join(err, json.Unmarshal(members[paramIDToken], &idToken))
	}

	// The members which were given are kept as they are, so that no number loses precision.
	request, requested := map[string]any{}, map[string]any{}

	for name, member := range members {
		request[name] = member
	}

	for name, member := range idToken {
		requested[name] = member
	}

	// OpenID Connect Core 1.0 Section 5.5.1.1: the 'acr' claim is requested as essential, with the accepted values.
	requested[ClaimACR] = map[string]any{memberEssential: true, memberValues: acr}
	request[paramIDToken] = requested

	data, failure := json.Marshal(request, json.Deterministic(true))

	// The reason is not included as it may quote a value.
	if errors.Join(err, failure) != nil {
		return "", errClaimsEncoding
	}

	return string(data), nil
}
