// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"fmt"
	"maps"
)

// ClaimsRequest requests individual claims, OpenID Connect Core 1.0 Section 5.5, by their names, such as [ClaimEmail]. They
// are added to those which the scopes request.
type ClaimsRequest struct {
	// UserInfo are the claims which are requested of the UserInfo endpoint, see [Client.UserInfo].
	UserInfo map[string]ClaimRequest

	// IDToken are the claims which are requested of the ID Token.
	IDToken map[string]ClaimRequest
}

// ClaimRequest is what is requested of one claim. The zero value requests it without a condition, as a Voluntary Claim.
type ClaimRequest struct {
	// Essential says that the claim is needed for what the end user wants to do. The server may still leave it out.
	Essential bool

	// Value is the value which the claim must have to be returned. Nil means any.
	Value any

	// Values are several of those, in order of preference. It cannot be given with Value, and cannot be empty when it is not
	// nil.
	Values []any

	// Members are members which other specifications define, such as those of 'verified_claims' of OpenID Connect for
	// Identity Assurance 1.0. They cannot have the name of one which has a field.
	Members map[string]any
}

// WithClaims requests individual claims with the 'claims' parameter, OpenID Connect Core 1.0 Section 5.5. The values are
// marshaled with encoding/json/v2 when this is called, and what cannot be is [ErrOptionInvalid]. It requires the 'openid'
// scope. A later one replaces it, as does a 'claims' of [WithParameter], which can also send a form that [ClaimRequest]
// cannot. A request without a claim is not sent.
//
// The flow fails when the ID Token does not have what the server must meet, or else fail, too:
//
//   - 'acr' of the ID Token, when it is Essential and has values, is as with [WithRequiredACR], which is preferable as it
//     also works with a server which does not support this parameter. Only one of them can say what it must be, and
//     values of it cannot be given together with [WithACRValues].
//   - 'auth_time' of the ID Token must be present when it is Essential.
//   - 'sub' of the ID Token must have the value, of which there can be only one. This has the same end user sign in again.
//
// Any other claim may be absent, also when it is Essential, as Section 5.5.1 does not let the server fail for it: the end
// user may have refused it. The application must look for what it needs in the claims of the ID Token and the UserInfo.
//
// A server need not support the parameter, which it says with Metadata.ClaimsParameterSupported, and the device
// authorization flow has no specification for it. It is sent in any case, as a server which does not support it ignores it,
// and the checks above are still made.
func WithClaims(request ClaimsRequest) AuthenticationOption {
	value, err := request.parameter()

	return authenticationOption(func(o *authentication) error {
		o.parameters[paramClaims] = value
		o.checkedClaims = value != ""

		return err
	})
}

func (r ClaimsRequest) parameter() (string, error) {
	request := map[string]any{}

	for name, claims := range map[string]map[string]ClaimRequest{memberUserInfo: r.UserInfo, paramIDToken: r.IDToken} {
		if len(claims) == 0 {
			continue
		}

		members := make(map[string]any, len(claims))

		for claim, requested := range claims {
			value, ok := requested.members()
			if claim == "" || !ok {
				return "", fmt.Errorf("%w: the request for the claim '%s' of '%s' is invalid", ErrOptionInvalid, SanitizeServerText(claim), name)
			}

			// Section 5.5.1 has null for a claim without a condition.
			if len(value) == 0 {
				members[claim] = nil

				continue
			}

			members[claim] = value
		}

		request[name] = members
	}

	if len(request) == 0 {
		return "", nil
	}

	// OpenID Connect Core 1.0 Section 5.5: the claims parameter is a JSON object.
	data, err := json.Marshal(request, json.Deterministic(true))
	if err != nil {
		// The reason is not included as it may quote a value.
		return "", fmt.Errorf("%w: the claims request cannot be encoded as json", ErrOptionInvalid)
	}

	return string(data), nil
}

func (r ClaimRequest) members() (members map[string]any, ok bool) {
	for _, name := range []string{memberEssential, memberValue, memberValues} {
		if _, present := r.Members[name]; present {
			return nil, false
		}
	}

	if r.Values != nil && (len(r.Values) == 0 || r.Value != nil) {
		return nil, false
	}

	members = map[string]any{}
	maps.Copy(members, r.Members)

	if r.Essential {
		// OpenID Connect Core 1.0 Section 5.5.1: the essential member is only sent when it is true, as false is the
		// default.
		members[memberEssential] = true
	}

	if r.Value != nil {
		members[memberValue] = r.Value
	}

	if r.Values != nil {
		members[memberValues] = r.Values
	}

	return members, true
}
