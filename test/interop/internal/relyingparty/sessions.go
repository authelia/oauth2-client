// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package relyingparty

import (
	"maps"
	"slices"
)

// Set adds or replaces the session with the ID.
func (s *AppSessions) Set(id string, session AppSession) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessions == nil {
		s.sessions = map[string]AppSession{}
	}

	s.sessions[id] = session
}

// Get returns the session with the ID, or an empty one.
func (s *AppSessions) Get(id string) AppSession {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.sessions[id]
}

// IDs returns the IDs of the sessions which are open.
func (s *AppSessions) IDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.Collect(maps.Keys(s.sessions))
}
