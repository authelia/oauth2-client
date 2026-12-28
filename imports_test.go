// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportBoundary(t *testing.T) {
	const (
		module   = "authelia.com/client/oauth2"
		provider = "authelia.com/provider/oauth2"
		jose     = "authelia.com/provider/jose"
		msgp     = "github.com/tinylib/msgp/msgp"
		fwd      = "github.com/philhofer/fwd"
	)

	output, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").Output()

	var stderr string

	if exitError := (*exec.ExitError)(nil); errors.As(err, &exitError) {
		stderr = string(exitError.Stderr)
	}

	require.NoError(t, err, stderr)

	dependencies := strings.Fields(string(output))
	require.Contains(t, dependencies, module)

	for _, dependency := range dependencies {
		assert.False(t, strings.HasPrefix(dependency, provider), "the provider must not be imported: %s", dependency)

		first, _, _ := strings.Cut(dependency, "/")

		if !strings.Contains(first, ".") || first == "vendor" || dependency == module || strings.HasPrefix(dependency, module+"/") {
			continue
		}

		permitted := dependency == jose || strings.HasPrefix(dependency, jose+"/") || dependency == msgp || dependency == fwd

		assert.True(t, permitted, "only the standard library, jose and msgp may be imported: %s", dependency)
	}
}
