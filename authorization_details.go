// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"slices"
)

// AuthorizationDetail is one object of 'authorization_details', RFC 9396 Section 2, as the server sent it. It is kept as
// JSON, so that the members which only the API knows, and numbers of any size, stay as they are.
//
// Warning: it marshals to that JSON, which may be personal data, such as the accounts of the end user. It is redacted when
// it is formatted or is itself the value which is logged, but a struct, slice or map which has one must not be logged with a
// JSON handler.
type AuthorizationDetail struct {
	name  string
	value jsontext.Value
}

// AuthorizationDetailFields are the members of an authorization detail which RFC 9396 Section 2.2 defines for every API. A
// type of the application can embed them beside its own members. A slice which is empty but not nil is sent, as some APIs
// have the server fill it.
type AuthorizationDetailFields struct {
	// Type identifies the kind of the detail, which decides what the other members mean. It is required.
	Type string `json:"type"`

	// Locations are where the access token is to be used, typically the URIs of resource servers.
	Locations []string `json:"locations,omitzero"`

	// Actions are what is to be done there.
	Actions []string `json:"actions,omitzero"`

	// DataTypes are the kinds of data which are requested.
	DataTypes []string `json:"datatypes,omitzero"`

	// Identifier is a specific resource of the API.
	Identifier string `json:"identifier,omitempty"`

	// Privileges are the levels of privilege which are requested.
	Privileges []string `json:"privileges,omitzero"`
}

// Type returns the 'type' member, which says what the others mean.
func (d AuthorizationDetail) Type() string {
	return d.name
}

// Decode stores the detail in the value pointed to by dest, following the rules of [json.Unmarshal] of
// encoding/json/v2, which match member names exactly. A failure is [ErrResponseInvalid].
func (d AuthorizationDetail) Decode(dest any) error {
	// The reason is not included as it may quote a member.
	if err := json.Unmarshal(d.value, dest); err != nil {
		return fmt.Errorf("%w: the authorization detail cannot be decoded into the destination", ErrResponseInvalid)
	}

	return nil
}

// MarshalJSON returns the object. One which has no type is an error.
func (d AuthorizationDetail) MarshalJSON() ([]byte, error) {
	if d.name == "" {
		return nil, errAuthorizationDetail
	}

	return slices.Clone(d.value), nil
}

// UnmarshalJSON accepts an object with a 'type' which is a string and not empty.
func (d *AuthorizationDetail) UnmarshalJSON(data []byte) error {
	var fields struct {
		Type string `json:"type"`
	}

	value := jsontext.Value(slices.Clone(data))

	// The reason is not included as it may quote a member.
	if value.Kind() != jsontext.KindBeginObject || json.Unmarshal(value, &fields) != nil || fields.Type == "" || value.Compact() != nil {
		return errAuthorizationDetail
	}

	d.name, d.value = fields.Type, value

	return nil
}

// Format implements [fmt.Formatter], writing the output of [AuthorizationDetail.String] for every verb.
func (d AuthorizationDetail) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, d.String())
}

// LogValue implements [slog.LogValuer] with the output of [AuthorizationDetail.String].
func (d AuthorizationDetail) LogValue() slog.Value {
	return slog.StringValue(d.String())
}

// String implements [fmt.Stringer]. It has only the type, so that it is safe to log.
func (d AuthorizationDetail) String() string {
	return "AuthorizationDetail{type: " + SanitizeServerText(d.name) + "}"
}

// GoString implements [fmt.GoStringer] with the output of [AuthorizationDetail.String].
func (d AuthorizationDetail) GoString() string {
	return d.String()
}

// WithAuthorizationDetails requests these authorization details, RFC 9396, with the 'authorization_details' parameter. Each
// is marshaled with encoding/json/v2 when this is called, and must be a JSON object with a 'type', else [ErrOptionInvalid].
// It can be a struct, which may embed [AuthorizationDetailFields], a map, a [jsontext.Value] or an [AuthorizationDetail].
// The details of several options accumulate, so values of different types can each have an option.
//
// A type which the metadata does not list in 'authorization_details_types_supported' is [ErrMetadataUnsupported], as the
// server must refuse it. An empty list in Config.Metadata.AuthorizationDetailsTypesSupported turns this check off. A server
// which refuses the details returns a [ServerError] with the code 'invalid_authorization_details'.
//
// The end user may grant less than was requested, and the server may add to it. The meaning of the details belongs to the
// API, so the library cannot compare them: read Token.AuthorizationDetails of the [Result] before relying on them.
//
// For [Client.Refresh] they narrow the access token. The server refuses what was not granted. Without them the server decides
// which details the token has, normally all which were granted. Result.GrantedAuthorizationDetails is not changed, so a later
// refresh can request others of them.
//
// Warning: without [WithPAR] or [Config.RequestObjects] the details are in the URL of an authorization request. The end user
// can then change them, and RFC 9396 Section 12 says that a client MUST protect them when that matters, as for a payment.
// They may also be in the history of the browser and in logs, which only [WithPAR] or an encrypted request object prevents.
func WithAuthorizationDetails[T any](details ...T) AccessOption {
	made, err := newAuthorizationDetails(details)

	return accessOption(func(a *access) error {
		a.details = append(a.details, made...)

		return err
	})
}

func newAuthorizationDetails[T any](values []T) ([]AuthorizationDetail, error) {
	details := make([]AuthorizationDetail, len(values))

	for i, value := range values {
		data, err := json.Marshal(value)
		if err == nil {
			err = details[i].UnmarshalJSON(data)
		}

		// The reason is not included as it may quote the value.
		if err != nil {
			return nil, fmt.Errorf("%w: %w, at index %d", ErrOptionInvalid, errAuthorizationDetail, i)
		}
	}

	return details, nil
}

func parseAuthorizationDetails(value jsontext.Value) (details []AuthorizationDetail, ok bool) {
	if len(value) == 0 || value.Kind() == jsontext.KindNull {
		return nil, true
	}

	if json.Unmarshal(value, &details) != nil {
		return nil, false
	}

	return details, true
}

func memberAuthorizationDetails(object jsontext.Value) ([]AuthorizationDetail, bool) {
	var members struct {
		Details jsontext.Value `json:"authorization_details"`
	}

	if json.Unmarshal(object, &members) != nil {
		return nil, false
	}

	return parseAuthorizationDetails(members.Details)
}

func authorizationDetailsParameter(details []AuthorizationDetail) string {
	if len(details) == 0 {
		return ""
	}

	// Each detail is valid JSON, so this cannot fail.
	data, _ := json.Marshal(details)

	return string(data)
}

func checkAuthorizationDetails(metadata Metadata, details []AuthorizationDetail) error {
	for _, detail := range details {
		if !advertises(metadata.AuthorizationDetailsTypesSupported, detail.name) {
			return notAdvertised("authorization details type", metadata.AuthorizationDetailsTypesSupported, detail.name)
		}
	}

	return nil
}
