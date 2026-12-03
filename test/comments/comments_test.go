//go:build comments

// Package comments is the check of the width of Identity's comments that lint runs: a comment line
// keeps within width columns, counting a tab as one, as Identity's code was written. Code generated
// under gen/ and the directives that begin with //go: are exempt, because nobody wraps them.
package comments

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// width is the widest comment line, in columns.
const width = 110

// root is the module's directory, as seen from this package.
const root = "../.."

func TestEveryCommentKeepsItsWidth(t *testing.T) {
	files := 0
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := entry.Name()
		if entry.IsDir() {
			if name != root && (strings.HasPrefix(base, ".") || strings.HasPrefix(base, "_") ||
				base == "testdata" || base == "vendor" || base == "gen") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(base, ".go") {
			return nil
		}
		files++
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		lines := bufio.NewScanner(file)
		for number := 1; lines.Scan(); number++ {
			if line := lines.Text(); tooWide(line) {
				relative, _ := filepath.Rel(root, name)
				t.Errorf("%s:%d: a comment line of %d columns, wider than %d", filepath.ToSlash(relative), number,
					utf8.RuneCountInString(line), width)
			}
		}
		return lines.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	// A check that finds no file would pass by checking nothing.
	if files == 0 {
		t.Error("the check found no Go file")
	}
}

// The width counts a tab as one column and leaves code and directives alone.
func TestTheWidthCountsATabAsOneColumn(t *testing.T) {
	for _, c := range []struct {
		line string
		wide bool
	}{
		{"// " + strings.Repeat("x", width-3), false},
		{"// " + strings.Repeat("x", width-2), true},
		{"\t\t// " + strings.Repeat("x", width-5), false},
		{"\t\t// " + strings.Repeat("x", width-4), true},
		{"// " + strings.Repeat("é", width-3), false},
		{"//go:generate " + strings.Repeat("x", width), false},
		{"\tx := \"" + strings.Repeat("x", width) + "\"", false},
	} {
		if got := tooWide(c.line); got != c.wide {
			t.Errorf("tooWide of a line of %d columns = %t, want %t", utf8.RuneCountInString(c.line), got, c.wide)
		}
	}
}

// tooWide reports whether the line is a comment line wider than width.
func tooWide(line string) bool {
	comment := strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(comment, "//") || strings.HasPrefix(comment, "//go:") {
		return false
	}
	return utf8.RuneCountInString(line) > width
}
