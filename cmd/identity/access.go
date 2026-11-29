package main

import (
	"bytes"
	"errors"
	"fmt"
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

// readAccess reads the access files in dir, which the deployment renders from the shared contracts of
// the installed set, one file access/<target slug>.yaml for each target (Identity ADR 0009), and returns
// the operations that each pair of caller and target may call. The contracts' lint checks the files
// against their JSON Schema; this refuses a file whose form Identity could misread.
func readAccess(dir string) (issuing.Permits, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("the access files: %w", err)
	}
	permits := issuing.Permits{}
	read := 0
	for _, entry := range entries {
		target, isFile := strings.CutSuffix(entry.Name(), ".yaml")
		if !isFile || entry.IsDir() {
			continue
		}
		if !issuing.IsSlug(target) {
			return nil, fmt.Errorf("the access file %s does not name a deployable's slug", entry.Name())
		}
		operations, err := readAccessFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("the access file %s: %w", entry.Name(), err)
		}
		for operation, callers := range operations {
			for _, caller := range callers {
				pair := issuing.Pair{Caller: caller, Target: target}
				permits[pair] = append(permits[pair], operation)
			}
		}
		read++
	}
	if read == 0 {
		return nil, fmt.Errorf("the access files: %s holds none", dir)
	}
	for pair := range permits {
		slices.Sort(permits[pair])
	}
	return permits, nil
}

// readAccessFile reads one access file and returns its callers by operation.
func readAccessFile(path string) (map[string][]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		ProtectedWrites *bool               `yaml:"protected_writes"`
		Operations      map[string][]string `yaml:"operations"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		return nil, err
	}
	if file.ProtectedWrites == nil || file.Operations == nil {
		return nil, errors.New("protected_writes and operations are required")
	}
	for operation, callers := range file.Operations {
		if !operationID.MatchString(operation) {
			return nil, fmt.Errorf("%q is not an operationId", operation)
		}
		if len(callers) == 0 {
			return nil, fmt.Errorf("%s lists no caller", operation)
		}
		for n, caller := range callers {
			if !issuing.IsSlug(caller) || slices.Contains(callers[:n], caller) {
				return nil, fmt.Errorf("%s lists %q, which is not a slug or is listed twice", operation, caller)
			}
		}
	}
	return file.Operations, nil
}
