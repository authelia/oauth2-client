// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// StepUpChallenge is what an API requires of the authentication of the end user, which that of the access token does not
// meet, as defined by RFC 9470. The API chose it, so it is untrusted text.
type StepUpChallenge struct {
	// ACRValues are the Authentication Context Class References one of which the API requires, in order of preference.
	ACRValues []string

	// MaxAge is how long ago the end user may have been authenticated, or nil when the API does not say.
	MaxAge *time.Duration

	// Scopes are the scopes which the API requires, when it says that they are missing too. [WithStepUp] does not request
	// them, as the application decides what an API may ask for.
	Scopes []string
}

// ReadStepUpChallenge returns the first challenge with the error 'insufficient_user_authentication' of the header of a
// response of an API, which normally has the status 401. It is false when there is none which can be read: a challenge must
// be of the 'Bearer' or 'DPoP' scheme, repeat no parameter and have a 'max_age' from 0 to 2147483647 when it has one.
//
// The access token cannot be made to meet the challenge, also not by a refresh. The application sends the end user to the
// authorization server again with [WithStepUp]. It must limit how often, as an API may refuse every token, and should do
// so only for an API which it trusts to interrupt the end user.
func ReadStepUpChallenge(header http.Header) (*StepUpChallenge, bool) {
	for _, value := range header.Values(headerWWWAuthenticate) {
		for _, challenge := range parseChallenges(value) {
			if stepUp := challenge.stepUp(); stepUp != nil {
				return stepUp, true
			}
		}
	}

	return nil, false
}

// WithStepUp requests what the challenge of an API requires, with 'acr_values' and 'max_age'. A nil challenge, and what a
// challenge does not have, changes nothing.
//
// Whether the new access token is enough is for the API to say, so an 'acr' which is another is not refused. A server which
// follows RFC 9470 Section 5 returns [ErrAuthenticationUnmet] instead of such a token. With the 'openid' scope the
// 'max_age' is checked in the ID Token as that of [WithMaxAge] is, and without it the parameter is only sent.
func WithStepUp(challenge *StepUpChallenge) AuthenticationOption {
	return authenticationOption(func(o *authentication) error {
		if challenge == nil {
			return nil
		}

		if len(challenge.ACRValues) > 0 {
			o.parameters[paramACRValues] = strings.Join(challenge.ACRValues, " ")
		}

		if challenge.MaxAge != nil {
			o.parameters[paramMaxAge] = strconv.FormatInt(int64(*challenge.MaxAge/time.Second), 10)
		}

		return nil
	})
}

type challenge struct {
	scheme string

	params map[string][]string
}

func errorChallenge(header http.Header, dpop bool) (found challenge, ok bool) {
	for _, value := range header.Values(headerWWWAuthenticate) {
		for _, candidate := range parseChallenges(value) {
			isDPoP := strings.EqualFold(candidate.scheme, tokenTypeDPoP)

			switch {
			case !isDPoP && !strings.EqualFold(candidate.scheme, tokenTypeBearer), !candidate.hasError():
			case isDPoP == dpop:
				return candidate, true
			case !ok:
				found, ok = candidate, true
			}
		}
	}

	return found, ok
}

func (c challenge) hasError() bool {
	// OAuth 2.0 Bearer Section 3, OAuth 2.1 Section 5.3.1: a challenge which repeats an error attribute is not used.
	return len(c.params[paramError]) == 1 && len(c.params[paramErrorDescription]) <= 1 && len(c.params[paramErrorURI]) <= 1
}

func (c challenge) stepUp() *StepUpChallenge {
	if !strings.EqualFold(c.scheme, tokenTypeBearer) && !strings.EqualFold(c.scheme, tokenTypeDPoP) {
		return nil
	}

	if !slices.Equal(c.params[paramError], []string{errorInsufficientUserAuthentication}) {
		return nil
	}

	single := func(name string) string { return strings.Join(c.params[name], " ") }

	for _, name := range []string{paramACRValues, paramMaxAge, paramScope} {
		if len(c.params[name]) > 1 {
			return nil
		}
	}

	stepUp := &StepUpChallenge{ACRValues: splitScopes([]string{single(paramACRValues)}), Scopes: splitScopes([]string{single(paramScope)})}

	if len(c.params[paramMaxAge]) == 0 {
		return stepUp
	}

	seconds, err := strconv.ParseUint(single(paramMaxAge), 10, 31)
	if err != nil {
		return nil
	}

	stepUp.MaxAge = new(time.Duration(seconds) * time.Second)

	return stepUp
}

func parseChallenges(value string) (challenges []challenge) {
	var params, first bool

	for rest := trimList(value); rest != ""; rest = trimList(rest) {
		name, after := cutToken(rest)
		if name == "" {
			return nil
		}

		rest = trimSpace(after)

		if params && strings.HasPrefix(rest, "=") {
			param, remaining, ok := cutValue(trimSpace(rest[1:]))
			if !ok {
				return nil
			}

			values := challenges[len(challenges)-1].params
			values[strings.ToLower(name)] = append(values[strings.ToLower(name)], param)
			first = false

			if rest = trimSpace(remaining); rest != "" && rest[0] != ',' {
				return nil
			}

			continue
		}

		// A challenge begins. The one before must have had the parameter which had to follow.
		if first {
			return nil
		}

		challenges = append(challenges, challenge{scheme: name, params: map[string][]string{}})

		var ok bool

		if rest, params, first, ok = cutChallengeStart(after); !ok {
			return nil
		}
	}

	return challenges
}

func cutChallengeStart(after string) (rest string, params, first, ok bool) {
	rest, spaced := trimSpace(after), strings.HasPrefix(after, " ")

	switch {
	case rest == "" || rest[0] == ',':
		return rest, spaced, false, true
	case !spaced:
		return "", false, false, false
	}

	if remaining, isToken68 := cutToken68(rest); isToken68 {
		return remaining, false, false, true
	}

	return rest, true, true, true
}

func trimSpace(value string) string {
	return strings.TrimLeft(value, " \t")
}

func trimList(value string) string {
	return strings.TrimLeft(value, " \t,")
}

func isTokenChar(c byte) bool {
	return isAlphaNumeric(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isAlphaNumeric(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

func cutToken(value string) (token, rest string) {
	end := 0
	for end < len(value) && isTokenChar(value[end]) {
		end++
	}

	return value[:end], value[end:]
}

func cutToken68(value string) (rest string, ok bool) {
	end := 0
	for end < len(value) && (isAlphaNumeric(value[end]) || strings.IndexByte("-._~+/", value[end]) >= 0) {
		end++
	}

	if end == 0 {
		return "", false
	}

	rest = trimSpace(strings.TrimLeft(value[end:], "="))

	return rest, rest == "" || rest[0] == ','
}

func cutValue(value string) (param, rest string, ok bool) {
	if !strings.HasPrefix(value, `"`) {
		param, rest = cutToken(value)

		return param, rest, param != ""
	}

	var unquoted strings.Builder

	for i := 1; i < len(value); i++ {
		switch value[i] {
		case '"':
			return unquoted.String(), value[i+1:], true
		case '\\':
			if i++; i == len(value) {
				return "", "", false
			}
		}

		unquoted.WriteByte(value[i])
	}

	return "", "", false
}
