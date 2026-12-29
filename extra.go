// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

func marshalWithExtra[T any](value T, extra map[string]any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || len(extra) == 0 {
		return data, err
	}

	var members map[string]any

	if err = json.Unmarshal(data, &members); err != nil {
		return nil, err
	}

	if err = checkExtra("the value", extra, memberNames[T]()); err != nil {
		return nil, err
	}

	maps.Copy(members, extra)

	return json.Marshal(members, json.Deterministic(true))
}

func checkExtra(owner string, extra map[string]any, refused []string) error {
	for name := range extra {
		if slices.Contains(refused, name) {
			return fmt.Errorf("%w: the Extra of %s must not have the member %s", ErrConfigInvalid, owner, name)
		}
	}

	return nil
}

func unmarshalWithExtra[T any](data []byte, opts ...json.Options) (value T, extra map[string]any, err error) {
	if err = json.Unmarshal(data, &value, opts...); err != nil {
		return value, nil, err
	}

	var members map[string]jsontext.Value

	if err = json.Unmarshal(data, &members); err != nil {
		return value, nil, err
	}

	for _, name := range memberNames[T]() {
		delete(members, name)
	}

	for name, raw := range members {
		var member any

		// A number which is too large is valid JSON, and must not prevent the use of the other members.
		if json.Unmarshal(raw, &member) != nil {
			continue
		}

		if extra == nil {
			extra = map[string]any{}
		}

		extra[name] = member
	}

	return value, extra, nil
}

func decodeInto(value, dest any, name string) error {
	data, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(data, dest)
	}

	// The reason is not included as it may quote a value.
	if err != nil {
		return fmt.Errorf("%w: the %s cannot be decoded into the destination", ErrResponseInvalid, name)
	}

	return nil
}

func memberNames[T any]() (names []string) {
	for field := range reflect.TypeFor[T]().Fields() {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "-" {
			names = append(names, name)
		}
	}

	return names
}
