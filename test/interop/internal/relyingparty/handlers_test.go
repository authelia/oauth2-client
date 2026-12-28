// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package relyingparty_test

import (
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExampleCopy(t *testing.T) {
	const first = "type appsession"

	original, order := declarationsOf(t, "../../../../example_test.go", "../../../../const_external_test.go")
	copied, _ := declarationsOf(t, "handlers.go", "const.go")

	begin := slices.Index(order, first)
	require.GreaterOrEqual(t, begin, 0, "example_test.go has no %q, where the handlers which are copied begin", first)

	names := slices.DeleteFunc(order[begin:], func(name string) bool {
		return strings.HasPrefix(name, "func example") || strings.HasPrefix(name, "const error") || name == "const statecookie"
	})

	require.Contains(t, names, "const sessioncookie")
	require.Contains(t, names, "const logoutcookie")
	require.Contains(t, names, "func backchannellogout")

	for _, name := range names {
		require.Contains(t, copied, name, "handlers.go has no copy of %q of example_test.go", name)
		require.Equal(t, original[name], copied[name],
			"the copy of %q in handlers.go differs from example_test.go: make the same change in both", name)
	}
}

func declarationsOf(t *testing.T, paths ...string) (declarations map[string]string, order []string) {
	t.Helper()

	declarations = map[string]string{}
	files := token.NewFileSet()

	add := func(name string, node any) {
		var text strings.Builder

		require.NoError(t, format.Node(&text, files, node))

		lines := slices.DeleteFunc(strings.Split(text.String(), "\n"), func(line string) bool { return line == "" })

		declarations[name] = strings.Join(lines, "\n")
		order = append(order, name)
	}

	for _, path := range paths {
		parsed, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		require.NoError(t, err)

		ast.Inspect(parsed, func(node ast.Node) bool {
			if identifier, ok := node.(*ast.Ident); ok {
				identifier.Name = strings.ToLower(identifier.Name)
			}

			return true
		})

		for _, declaration := range parsed.Decls {
			switch declaration := declaration.(type) {
			case *ast.FuncDecl:
				name := "func " + declaration.Name.Name

				if declaration.Recv != nil {
					name = "method " + declaration.Name.Name
				}

				add(name, declaration)
			case *ast.GenDecl:
				for _, spec := range declaration.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						add("type "+spec.Name.Name, spec)
					case *ast.ValueSpec:
						add("const "+spec.Names[0].Name, spec)
					}
				}
			}
		}
	}

	return declarations, order
}
