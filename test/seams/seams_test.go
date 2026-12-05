//go:build seams

// Package seams is the check of Identity's test seams that lint runs (Identity ADR 0009, "Test
// seams"). Tests are written at the seams alone, and no seam lies inside Identity, so every test
// sits in a directory that seams lists. A test tool, which Identity does not ship, stays out of the
// binary. A scenario starts no container but Identity's own and the images that images lists, each
// pinned by digest, because the neighbours are fakes in the test process. No test reads a file
// outside the project, which scenario-test may not (the table under "Nx" of the layout standard).
// The tables change together with the record.
package seams

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// seams are the directories, relative to the module, in which a test may sit: the deployable
// contract seam in test/scenario, the target contract-test in test/contract, and the checks that
// lint runs.
var seams = []string{
	"test/scenario",
	"test/contract",
	"test/layers",
	"test/seams",
	"test/comments",
}

// testTools are the modules of the libraries that only the tests use ("Test seams" and "Libraries"
// of Identity ADR 0009): testcontainers-go, and the Docker client that it and the scenarios use.
var testTools = []string{
	"github.com/testcontainers/testcontainers-go",
	"github.com/moby/moby/client",
}

// ownImage is Identity's own image, which the target image builds, so it carries no digest.
const ownImage = "contelys/identity"

// images are the repositories of the other images that a scenario may start or build on:
// PostgreSQL, Kafka, Keycloak and Mailpit at the test baseline, Prometheus for the checks of the
// signals, Python under the image of the realm's Ansible play, and Go under the lossy relay.
var images = []string{
	"postgres",
	"apache/kafka",
	"quay.io/keycloak/keycloak",
	"axllent/mailpit",
	"prom/prometheus",
	"python",
	"golang",
}

// root is the module's directory, as seen from this package.
const root = "../.."

func TestEveryTestSitsAtASeam(t *testing.T) {
	found := 0
	for _, file := range moduleFiles(t, ".", isGo) {
		if !strings.HasSuffix(file, "_test.go") {
			continue
		}
		found++
		if !atSeam(path.Dir(file)) {
			t.Errorf("%s sits in %s, which is none of the seams %v", file, path.Dir(file), seams)
		}
	}
	// A check that finds no test would pass by checking nothing.
	if found == 0 {
		t.Error("the check found no test")
	}
}

func TestTestToolsStayOutOfTheBinary(t *testing.T) {
	modules := strings.Fields(string(goOutput(t, "list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}", "./cmd/...")))
	if len(modules) == 0 {
		t.Fatal("the binary depends on no module, not even its own")
	}
	for _, module := range slices.Compact(slices.Sorted(slices.Values(modules))) {
		if tool := testTool(module); tool != "" {
			t.Errorf("the binary depends on %s, of the test tool %s", module, tool)
		}
	}
}

func TestScenariosStartOnlyTheRecordedImages(t *testing.T) {
	references := imageReferences(t)
	// A run may tag the own image, so the check follows its starts through tagged, or a start of
	// another repository would pass unseen.
	if !slices.ContainsFunc(references, func(r reference) bool { return r.image == ownImage }) {
		t.Errorf("the check found no start of the image %s", ownImage)
	}
	if len(references) == 0 {
		t.Error("the check found no image that a test starts")
	}
	for _, reference := range references {
		if err := imageRefusal(reference.image); err != nil {
			t.Errorf("%s: %s: %v", reference.at, reference.image, err)
		}
	}
}

func TestTestsReadNothingOutsideTheProject(t *testing.T) {
	files := token.NewFileSet()
	for _, file := range moduleFiles(t, "test", isGo) {
		if within(file, "test/contract") {
			continue
		}
		parsed := parse(t, files, file)
		ast.Inspect(parsed, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			if value, err := strconv.Unquote(literal.Value); err == nil && leaves(path.Dir(file), value) {
				t.Errorf("%s:%d: %q leaves the project", file, files.Position(literal.Pos()).Line, value)
			}
			return true
		})
	}
}

// The rules refuse what the record forbids, and let through what it allows.
func TestTheRulesRefuseWhatTheRecordForbids(t *testing.T) {
	for _, c := range []struct {
		dir     string
		allowed bool
	}{
		{seams[0], true},
		{seams[len(seams)-1], true},
		{"test/fixture", false},
		{"internal", false},
		{".", false},
	} {
		if atSeam(c.dir) != c.allowed {
			t.Errorf("a test in %s: allowed %t, want %t", c.dir, !c.allowed, c.allowed)
		}
	}

	for _, c := range []struct {
		module, tool string
	}{
		{testTools[0], testTools[0]},
		{testTools[0] + "/modules/postgres", testTools[0]},
		{"github.com/ancyloce/contelys-cloud-edge", ""},
		{testTools[0] + "-fork", ""},
	} {
		if got := testTool(c.module); got != c.tool {
			t.Errorf("testTool(%s) = %q, want %q", c.module, got, c.tool)
		}
	}

	digest := "@sha256:" + strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct {
		image   string
		allowed bool
	}{
		{ownImage, true},
		{ownImage + ":0.1.0", true},
		{images[0] + ":1.0" + digest, true},
		{images[0] + digest, true},
		{images[0] + ":1.0", false},
		{images[0] + "@sha256:0123", false},
		{"wiremock/wiremock:3.9.1" + digest, false},
		{"ghcr.io/shopify/toxiproxy" + digest, false},
	} {
		if err := imageRefusal(c.image); (err == nil) != c.allowed {
			t.Errorf("%s: allowed %t, want %t (%v)", c.image, err == nil, c.allowed, err)
		}
	}

	up := strings.Repeat("../", 3)
	for _, c := range []struct {
		dir, value string
		out        bool
	}{
		{"test/scenario", up + "contracts/access", true},
		{"test/scenario", "../" + "fixture/inputs", false},
		{"test/seams", "../" + "..", false},
		{"test/scenario", "testdata/routes.yaml", false},
		{"test/scenario", "https://edge.test/../x", false},
	} {
		if got := leaves(c.dir, c.value); got != c.out {
			t.Errorf("leaves(%s, %s) = %t, want %t", c.dir, c.value, got, c.out)
		}
	}
}

func atSeam(dir string) bool {
	return slices.ContainsFunc(seams, func(seam string) bool { return within(dir, seam) })
}

// testTool names the test tool whose module the module is, or is empty.
func testTool(module string) string {
	for _, tool := range testTools {
		if within(module, tool) {
			return tool
		}
	}
	return ""
}

var digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// imageRefusal is why a scenario may not start the image, or nil when it may.
func imageRefusal(image string) error {
	name, pin, pinned := strings.Cut(image, "@")
	repository := name
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		repository = name[:colon]
	}
	switch {
	case repository == ownImage:
		return nil
	case !pinned || !digest.MatchString(pin):
		return errors.New("the image is not pinned by digest")
	case !slices.Contains(images, repository):
		return fmt.Errorf("the record names only the images %v", images)
	}
	return nil
}

// leaves reports whether the relative path value, read from a file in dir, lies outside the module.
func leaves(dir, value string) bool {
	if value != ".." && !strings.HasPrefix(value, "../") {
		return false
	}
	joined := path.Join(dir, value)
	return joined == ".." || strings.HasPrefix(joined, "../")
}

func within(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}

// reference is an image that a test starts, and where it names it.
type reference struct{ at, image string }

// imageReferences reads the image of each Image field and of each call Run(ctx, image, ...) in the
// Go files under test/, followed to the constant or variable that holds it, and the image of each
// FROM of a Dockerfile under test/. An image that the check cannot follow, such as a parameter, is
// named where its value is written, and found there.
func imageReferences(t *testing.T) []reference {
	t.Helper()
	files := token.NewFileSet()
	values := map[string]string{}
	parsed := map[string]*ast.File{}
	for _, file := range moduleFiles(t, "test", isGo) {
		f := parse(t, files, file)
		parsed[file] = f
		for _, declaration := range f.Decls {
			general, ok := declaration.(*ast.GenDecl)
			if !ok || (general.Tok != token.CONST && general.Tok != token.VAR) {
				continue
			}
			for _, spec := range general.Specs {
				value := spec.(*ast.ValueSpec)
				for i, name := range value.Names {
					if i < len(value.Values) {
						if text, ok := imageLiteral(value.Values[i]); ok {
							values[path.Dir(file)+" "+name.Name] = text
							values[f.Name.Name+"."+name.Name] = text
						}
					}
				}
			}
		}
	}
	var references []reference
	for _, file := range slices.Sorted(func(yield func(string) bool) {
		for name := range parsed {
			if !yield(name) {
				return
			}
		}
	}) {
		ast.Inspect(parsed[file], func(node ast.Node) bool {
			var expression ast.Expr
			switch node := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := node.Key.(*ast.Ident); ok && key.Name == "Image" {
					expression = node.Value
				}
			case *ast.CallExpr:
				if selector, ok := node.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Run" && len(node.Args) >= 2 {
					expression = node.Args[1]
				}
			}
			if expression == nil {
				return true
			}
			if image, ok := resolve(expression, path.Dir(file), values); ok {
				at := fmt.Sprintf("%s:%d", file, files.Position(expression.Pos()).Line)
				references = append(references, reference{at, image})
			}
			return true
		})
	}
	for _, file := range moduleFiles(t, "test", func(name string) bool { return strings.HasPrefix(name, "Dockerfile") }) {
		references = append(references, dockerfileImages(t, file)...)
	}
	return references
}

func resolve(expression ast.Expr, dir string, values map[string]string) (string, bool) {
	switch expression := expression.(type) {
	case *ast.BasicLit:
		return stringLiteral(expression)
	case *ast.Ident:
		value, ok := values[dir+" "+expression.Name]
		return value, ok
	case *ast.SelectorExpr:
		if pkg, ok := expression.X.(*ast.Ident); ok {
			value, ok := values[pkg.Name+"."+expression.Sel.Name]
			return value, ok
		}
	}
	return "", false
}

// imageLiteral is the string that expression writes, or, for a call of the scenarios' tagged, the
// repository that its first argument writes: the tag that a run may set leaves the repository as
// written.
func imageLiteral(expression ast.Expr) (string, bool) {
	if call, ok := expression.(*ast.CallExpr); ok {
		if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "tagged" && len(call.Args) == 2 {
			return stringLiteral(call.Args[0])
		}
	}
	return stringLiteral(expression)
}

func stringLiteral(expression ast.Expr) (string, bool) {
	literal, ok := expression.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(literal.Value)
	return value, err == nil
}

// dockerfileImages reads the image of each FROM, leaving out scratch, a stage of the same file and
// an image that an argument names.
func dockerfileImages(t *testing.T, file string) []reference {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(root, file))
	if err != nil {
		t.Fatal(err)
	}
	var references []reference
	stages := map[string]bool{"scratch": true}
	lines := bufio.NewScanner(bytes.NewReader(content))
	for number := 1; lines.Scan(); number++ {
		fields := strings.Fields(lines.Text())
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		fields = slices.DeleteFunc(fields[1:], func(field string) bool { return strings.HasPrefix(field, "--") })
		if len(fields) == 0 {
			continue
		}
		if image := fields[0]; !stages[strings.ToLower(image)] && !strings.Contains(image, "$") {
			references = append(references, reference{fmt.Sprintf("%s:%d", file, number), image})
		}
		if len(fields) >= 3 && strings.EqualFold(fields[1], "AS") {
			stages[strings.ToLower(fields[2])] = true
		}
	}
	return references
}

func isGo(name string) bool { return strings.HasSuffix(name, ".go") }

// moduleFiles lists the files under dir of the module whose names match, as the go command sees the
// module: it leaves out directories that begin with a dot or an underscore, testdata, vendor and
// nested modules.
func moduleFiles(t *testing.T, dir string, match func(name string) bool) []string {
	t.Helper()
	var files []string
	start := filepath.Join(root, dir)
	err := filepath.WalkDir(start, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := entry.Name()
		if entry.IsDir() {
			if name != start && (strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") || base == "testdata" || base == "vendor") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(name, "go.mod")); err == nil && name != filepath.Clean(root) {
				return filepath.SkipDir
			}
			return nil
		}
		if match(base) {
			relative, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(relative))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func parse(t *testing.T, files *token.FileSet, file string) *ast.File {
	t.Helper()
	parsed, err := parser.ParseFile(files, filepath.Join(root, file), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// goOutput runs go with args in the module's directory and returns what it wrote.
func goOutput(t *testing.T, args ...string) []byte {
	t.Helper()
	command := exec.Command("go", args...)
	command.Dir = root
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return out
}
