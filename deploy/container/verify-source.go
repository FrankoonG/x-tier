//go:build ignore

// Run only by the operator-requested container build, never at application start.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type sourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

const xrayVersion = "v0.0.0-20260509173629-1bdb488c9ec0"
const xraySum = "h1:mbtNbmqqD/QCE2/1yipnlUbZ18NvJnhp5PTjBeUA4kI="
const xrayTree = "f8008702b68f9a7e74864e4d04b0b96b961588cd362fa766f69b61e816063616"

func validateModules() error {
	raw, err := exec.Command("go", "mod", "edit", "-json").Output()
	if err != nil {
		return fmt.Errorf("cannot parse module declarations")
	}
	type module struct{ Path, Version string }
	var file struct {
		Require []struct {
			Path, Version string
			Indirect      bool
		}
		Replace []struct{ Old, New module }
	}
	// Xray is the only in-tree replacement. Every other module, Rendr v2
	// included, resolves as published and is authenticated by go.sum.
	if json.Unmarshal(raw, &file) != nil || len(file.Replace) != 1 {
		return fmt.Errorf("unexpected module replacement set")
	}
	approved := map[string]string{"github.com/xtls/xray-core": "./third_party/xray-core"}
	seen := map[string]bool{}
	for _, replacement := range file.Replace {
		if seen[replacement.Old.Path] || replacement.Old.Version != "" || replacement.New.Version != "" || approved[replacement.Old.Path] != replacement.New.Path {
			return fmt.Errorf("unapproved module replacement")
		}
		seen[replacement.Old.Path] = true
	}
	versions := map[string]string{"github.com/xtls/xray-core": xrayVersion}
	for _, requirement := range file.Require {
		if wanted, ok := versions[requirement.Path]; ok {
			if requirement.Version != wanted || requirement.Indirect {
				return fmt.Errorf("unapproved source base version")
			}
			delete(versions, requirement.Path)
		}
	}
	if len(versions) != 0 {
		return fmt.Errorf("source base version is missing")
	}
	sums, err := os.ReadFile("go.sum")
	if err != nil {
		return err
	}
	for _, line := range []string{"github.com/xtls/xray-core " + xrayVersion + " " + xraySum} {
		found := false
		for _, actual := range strings.Split(string(sums), "\n") {
			found = found || strings.TrimSpace(actual) == line
		}
		if !found {
			return fmt.Errorf("source base checksum differs")
		}
	}
	return nil
}

func fileHash(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("not a regular source file: %s", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	return hex.EncodeToString(hash.Sum(nil)), size, err
}
func tree(root string) (map[string]sourceFile, string, error) {
	files := map[string]sourceFile{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in replacement tree")
		}
		if entry.IsDir() {
			return nil
		}
		digest, size, err := fileHash(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		files[relative] = sourceFile{Path: relative, SHA256: digest, Bytes: size}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	for _, name := range names {
		fmt.Fprintf(hash, "%s\x00%s\n", name, files[name].SHA256)
	}
	return files, hex.EncodeToString(hash.Sum(nil)), nil
}
func main() {
	goImage := flag.String("go-image", "", "")
	runtimeImage := flag.String("runtime-image", "", "")
	targetOS := flag.String("os", "", "")
	arch := flag.String("arch", "", "")
	version := flag.String("version", "", "")
	output := flag.String("output", "", "")
	flag.Parse()
	fail := func(err error) { fmt.Fprintln(os.Stderr, "container source validation:", err); os.Exit(1) }
	immutable := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$`)
	if !immutable.MatchString(*goImage) || !immutable.MatchString(*runtimeImage) || *targetOS != "linux" || (*arch != "amd64" && *arch != "arm64") || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$`).MatchString(*version) || strings.Contains(*version, "..") || *output == "" {
		fail(fmt.Errorf("immutable images, explicit Linux architecture and version are required"))
	}
	xrayFiles, xrayHash, err := tree("third_party/xray-core")
	if err != nil {
		fail(err)
	}
	if len(xrayFiles) != 998 || xrayHash != xrayTree {
		fail(fmt.Errorf("Xray differs from the approved 998-file source lock"))
	}
	if err := validateModules(); err != nil {
		fail(err)
	}
	release := map[string]any{"format": 1, "product": "xtier", "version": *version, "os": "linux", "arch": *arch}
	provenance := map[string]any{"go_image": *goImage, "runtime_image": *runtimeImage, "xray_base_version": xrayVersion, "xray_base_sum": xraySum, "xray_tree_sha256": xrayHash, "release_qualified": false}
	for name, value := range map[string]any{"release.json": release, "source.json": provenance} {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(filepath.Join(*output, name), append(data, '\n'), 0644); err != nil {
			fail(err)
		}
	}
}
