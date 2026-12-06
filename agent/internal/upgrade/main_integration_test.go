package upgrade

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// Structural guards complement the controlled processes. They prove actual
// entrypoint placement, rather than asserting two absent strings are ordered.
func TestLongRunningAgentHealthAndIndependentHelperEntrypoints(t *testing.T) {
	set := token.NewFileSet()
	main, err := parser.ParseFile(set, filepath.Join("..", "..", "cmd", "incudal-agent", "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mainBody *ast.BlockStmt
	for _, decl := range main.Decls {
		if function, ok := decl.(*ast.FuncDecl); ok && function.Name.Name == "main" {
			mainBody = function.Body
		}
	}
	if mainBody == nil {
		t.Fatal("real agent main not found")
	}
	var onceEnd token.Pos
	var calls []token.Pos
	ast.Inspect(mainBody, func(node ast.Node) bool {
		if branch, ok := node.(*ast.IfStmt); ok {
			if unary, ok := branch.Cond.(*ast.StarExpr); ok {
				if name, ok := unary.X.(*ast.Ident); ok && name.Name == "once" {
					onceEnd = branch.End()
				}
			}
		}
		if call, ok := node.(*ast.CallExpr); ok {
			if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "recordUpgradeHealth" {
				calls = append(calls, call.Pos())
			}
		}
		return true
	})
	if onceEnd == token.NoPos || len(calls) != 2 {
		t.Fatal("one-shot/initial/periodic heartbeat boundaries changed")
	}
	for _, call := range calls {
		if call <= onceEnd {
			t.Fatal("one-shot/startup helper mode can emit upgrade success health")
		}
	}

	helper, err := parser.ParseFile(set, filepath.Join("..", "..", "cmd", "incudal-agent-upgrade-supervisor", "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imported := range helper.Imports {
		if imported.Path.Value == `"incudal-agent/internal/provisioning"` || imported.Path.Value == `"incudal-agent/internal/guestguard"` || imported.Path.Value == `"os/exec"` {
			t.Fatal("independent helper must not start customer hooks or execute candidate programs")
		}
	}
}

func TestApplyCannotReachUnsupervisedBinaryReplacementOrRestart(t *testing.T) {
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "upgrade.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var apply *ast.FuncDecl
	for _, decl := range file.Decls {
		if function, ok := decl.(*ast.FuncDecl); ok && function.Name.Name == "Apply" {
			apply = function
		}
	}
	if apply == nil {
		t.Fatal("real Apply not found")
	}
	var verify, prepare token.Pos
	ast.Inspect(apply.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch selector.Sel.Name {
		case "verifyPackageSignature":
			verify = call.Pos()
		case "prepareSupervised":
			prepare = call.Pos()
		case "replaceBinary", "rollback", "restart", "Restart", "Rename", "Start":
			t.Fatal("Apply reached an unprotected binary/service mutation")
		}
		return true
	})
	if verify == token.NoPos || prepare == token.NoPos || verify >= prepare {
		t.Fatal("publisher verification must precede the supervised handoff")
	}
}
