package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	issuing "github.com/ancyloce/contelys-cloud-identity/internal/application/tokens"
)

// operationID is the form of an operationId in an access file.
var operationID = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,127}$`)

// access is what the access files of the installed set say: the operations that each pair of caller
// and target may call, and the registered domain services, those that hold protected writes and must
// acknowledge every minimum authority version (ADR 0050), by their slugs, sorted.
type access struct {
	permits    issuing.Permits
	registered []string
}

// readAccess reads the access files in dir, which the deployment renders from the shared contracts of
// the installed set, one file access/<target slug>.yaml for each target (Identity ADR 0009). The
// contracts' lint checks the files against their JSON Schema; this refuses a file whose form Identity
// could misread.
func readAccess(dir string) (access, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return access{}, fmt.Errorf("the access files: %w", err)
	}
	read := access{permits: issuing.Permits{}}
	files := 0
	for _, entry := range entries {
		target, isFile := strings.CutSuffix(entry.Name(), ".yaml")
		if !isFile || entry.IsDir() {
			continue
		}
		if !issuing.IsSlug(target) {
			return access{}, fmt.Errorf("the access file %s does not name a deployable's slug", entry.Name())
		}
		protectedWrites, operations, err := readAccessFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return access{}, fmt.Errorf("the access file %s: %w", entry.Name(), err)
		}
		for operation, callers := range operations {
			for _, caller := range callers {
				pair := issuing.Pair{Caller: caller, Target: target}
				read.permits[pair] = append(read.permits[pair], operation)
			}
		}
		if protectedWrites {
			read.registered = append(read.registered, target)
		}
		files++
	}
	if files == 0 {
		return access{}, fmt.Errorf("the access files: %s holds none", dir)
	}
	for pair := range read.permits {
		slices.Sort(read.permits[pair])
	}
	slices.Sort(read.registered)
	return read, nil
}

// readAccessFile reads one access file and returns whether it sets protected_writes and its callers by
// operation.
func readAccessFile(path string) (bool, map[string][]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return false, nil, err
	}
	var file struct {
		ProtectedWrites *bool               `yaml:"protected_writes"`
		Operations      map[string][]string `yaml:"operations"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return false, nil, err
	}
	if file.ProtectedWrites == nil || file.Operations == nil {
		return false, nil, errors.New("protected_writes and operations are required")
	}
	for _, operation := range slices.Sorted(maps.Keys(file.Operations)) {
		callers := file.Operations[operation]
		if !operationID.MatchString(operation) {
			return false, nil, fmt.Errorf("%q is not an operationId", operation)
		}
		if len(callers) == 0 {
			return false, nil, fmt.Errorf("%s lists no caller", operation)
		}
		for n, caller := range callers {
			if !issuing.IsSlug(caller) || slices.Contains(callers[:n], caller) {
				return false, nil, fmt.Errorf("%s lists %q, which is not a slug or is listed twice", operation, caller)
			}
		}
	}
	return *file.ProtectedWrites, file.Operations, nil
}
