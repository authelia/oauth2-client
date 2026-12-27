// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
)

// RequestedClaims are the names of the claims which the 'claims' parameter of an authorization request had, such as that of
// [WithClaims], by where they were requested. The names are sorted.
type RequestedClaims struct {
	// IDToken are those which were requested of the ID Token.
	IDToken []string `json:"id_token,omitempty"`

	// UserInfo are those which were requested of the UserInfo endpoint.
	UserInfo []string `json:"userinfo,omitempty"`
}

// ClaimLocations says where a claim should be. Both can be true, and neither is when nothing which was requested says that
// the server returns the claim.
type ClaimLocations struct {
	// IDToken is whether it should be in the ID Token, Result.IDToken.
	IDToken bool

	// UserInfo is whether it should be in the response of [Client.UserInfo].
	UserInfo bool
}

// ClaimLocations returns where OpenID Connect Core 1.0 says that the server returns a claim, such as [ClaimEmail], for what
// this login requested:
//
//   - The claims which the ID Token is made of, such as [ClaimAuthTime] and [ClaimACR], are in the ID Token (Section 2).
//     [ClaimSubject] is also in the UserInfo response (Section 5.3.2).
//   - Those of the scopes [ScopeProfile], [ScopeEmail], [ScopeAddress] and [ScopePhone] are in the UserInfo response, or in
//     the ID Token when the login gives no access token, which is only so with [ImplicitIDToken] (Section 5.4).
//   - Those of the 'claims' parameter are where they were requested, in addition to the above (Section 5.5). So a claim of a
//     scope which was also requested of the ID Token should be in both.
//
// A claim with a language tag, such as 'name#de', is where the claim without it is.
//
// This is what should be, and not what is. A server may leave out any claim about the end user, may ignore the 'claims'
// parameter when Metadata.ClaimsParameterSupported is not true, and may return more than was requested. Many put the claims
// of the scopes in the ID Token as well, and one without a UserInfo endpoint can put them nowhere else, see
// Metadata.UserInfoEndpoint. A claim which no specification has, such as 'groups', is only known here when the 'claims'
// parameter requested it. So use this to decide whether to call [Client.UserInfo], and look for the claim in what there is.
//
// Without the 'openid' scope neither is true. A result of [Client.ResultFromRefreshToken] does not know the 'claims'
// parameter of its login.
func (r *Result) ClaimLocations(name string) ClaimLocations {
	if !hasOpenID(r.Scopes) {
		return ClaimLocations{}
	}

	name = withoutLanguage(name)

	// A result which can only be refreshed is of a login which gave an access token.
	userInfo := r.Token.AccessToken != "" || r.Token.RefreshToken != ""
	scoped := slices.ContainsFunc(splitScopes(r.Scopes), func(scope string) bool { return slices.Contains(scopeClaims[scope], name) })

	return ClaimLocations{
		IDToken:  slices.Contains(idTokenOwnClaims, name) || (scoped && !userInfo) || hasClaim(r.RequestedClaims.IDToken, name),
		UserInfo: userInfo && (scoped || name == ClaimSubject || hasClaim(r.RequestedClaims.UserInfo, name)),
	}
}

func (c RequestedClaims) clone() RequestedClaims {
	return RequestedClaims{IDToken: slices.Clone(c.IDToken), UserInfo: slices.Clone(c.UserInfo)}
}

func hasClaim(names []string, name string) bool {
	return slices.ContainsFunc(names, func(requested string) bool { return withoutLanguage(requested) == name })
}

func withoutLanguage(name string) string {
	name, _, _ = strings.Cut(name, "#")

	return name
}

func readRequestedClaims(value string) RequestedClaims {
	var members map[string]jsontext.Value

	if json.Unmarshal([]byte(value), &members) != nil {
		return RequestedClaims{}
	}

	names := func(member string) []string {
		var claims map[string]jsontext.Value

		if len(members[member]) == 0 || json.Unmarshal(members[member], &claims) != nil {
			return nil
		}

		return slices.Sorted(maps.Keys(claims))
	}

	return RequestedClaims{IDToken: names(paramIDToken), UserInfo: names(memberUserInfo)}
}
