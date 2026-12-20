package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const (
	exitOK         = 0
	exitViolations = 1
	exitError      = 2
	maxTextWidth   = 80
)

var generatedPattern = regexp.MustCompile(`^// Code generated .* DO NOT EDIT\.$`)

type options struct {
	warn  bool
	roots []string
}

type violation struct {
	path string
	line int
	text string
}

func main() {
	syscall.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	files, err := collectFiles(opts.roots)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	violations, scanned, err := scanFiles(files)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	for _, item := range violations {
		fmt.Fprintf(stdout, "%s:%d: %s\n", item.path, item.line, item.text)
	}
	fmt.Fprintf(stdout, "%d files, %d violations\n", scanned, len(violations))
	if len(violations) == 0 || opts.warn {
		return exitOK
	}
	return exitViolations
}

func parseArgs(args []string) (options, error) {
	flags := flag.NewFlagSet("nocomments", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	warn := flags.Bool("warn", false, "")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	roots := flags.Args()
	if len(roots) == 0 {
		roots = []string{"cmd", "internal"}
	}
	return options{warn: *warn, roots: roots}, nil
}

func collectFiles(roots []string) ([]string, error) {
	seen := make(map[string]struct{})
	files := make([]string, 0)
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			seen[root] = struct{}{}
			continue
		}
		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && filepath.Ext(path) == ".go" {
				seen[path] = struct{}{}
			}
			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	}
	for path := range seen {
		files = append(files, path)
	}
	slices.Sort(files)
	return files, nil
}

func scanFiles(files []string) ([]violation, int, error) {
	violations := make([]violation, 0)
	scanned := 0
	for _, path := range files {
		found, skipped, err := scanFile(path)
		if err != nil {
			return nil, scanned, err
		}
		if skipped {
			continue
		}
		scanned++
		violations = append(violations, found...)
	}
	slices.SortStableFunc(violations, compareViolations)
	return violations, scanned, nil
}

func compareViolations(a, b violation) int {
	if a.path != b.path {
		return strings.Compare(a.path, b.path)
	}
	return a.line - b.line
}

func scanFile(path string) ([]violation, bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return nil, false, err
	}
	if hasGeneratedMarker(file) {
		return nil, true, nil
	}
	cgoAllowed := cgoCommentGroups(fset, file)
	violations := make([]violation, 0)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if isAllowed(comment, group, file.Package, cgoAllowed) {
				continue
			}
			position := fset.Position(comment.Pos())
			violations = append(violations, violation{
				path: path,
				line: position.Line,
				text: displayText(comment.Text),
			})
		}
	}
	return violations, false, nil
}

func hasGeneratedMarker(file *ast.File) bool {
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if comment.Pos() < file.Package && generatedPattern.MatchString(comment.Text) {
				return true
			}
		}
	}
	return false
}

func cgoCommentGroups(fset *token.FileSet, file *ast.File) map[*ast.CommentGroup]bool {
	allowed := make(map[*ast.CommentGroup]bool)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.IMPORT || !importsC(gen) {
			continue
		}
		markCgoPreamble(fset, file, gen, allowed)
	}
	return allowed
}

func markCgoPreamble(fset *token.FileSet, file *ast.File, gen *ast.GenDecl, allowed map[*ast.CommentGroup]bool) {
	if gen.Doc != nil {
		allowed[gen.Doc] = true
	}
	importLine := fset.Position(gen.Pos()).Line
	for _, group := range file.Comments {
		if fset.Position(group.End()).Line+1 == importLine {
			allowed[group] = true
		}
	}
}

func importsC(gen *ast.GenDecl) bool {
	for _, spec := range gen.Specs {
		imp, ok := spec.(*ast.ImportSpec)
		if ok && imp.Path.Value == `"C"` {
			return true
		}
	}
	return false
}

func isAllowed(comment *ast.Comment, group *ast.CommentGroup, packagePos token.Pos, cgoAllowed map[*ast.CommentGroup]bool) bool {
	text := comment.Text
	if strings.HasPrefix(text, "//go:") {
		return true
	}
	if comment.Pos() < packagePos && strings.HasPrefix(text, "// +build ") {
		return true
	}
	if cgoAllowed[group] {
		return true
	}
	return isLicenseLine(text)
}

func isLicenseLine(text string) bool {
	return strings.HasPrefix(text, "// Copyright ") || strings.HasPrefix(text, "// SPDX-License-Identifier: ")
}

func displayText(text string) string {
	collapsed := strings.Join(strings.Fields(text), " ")
	runes := []rune(collapsed)
	if len(runes) > maxTextWidth {
		return string(runes[:maxTextWidth])
	}
	return collapsed
}
