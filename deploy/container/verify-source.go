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
type sourceManifest struct {
	Schema      string       `json:"schema"`
	Module      string       `json:"module"`
	Kind        string       `json:"source_kind"`
	BaseVersion string       `json:"base_version"`
	BaseCommit  string       `json:"base_commit"`
	BaseSum     string       `json:"base_sum"`
	PatchPath   string       `json:"patch_path"`
	PatchSHA256 string       `json:"patch_sha256"`
	TreeSHA256  string       `json:"effective_tree_sha256"`
	Count       int          `json:"effective_tree_files"`
	Files       []sourceFile `json:"files"`
}

const xrayVersion = "v0.0.0-20260509173629-1bdb488c9ec0"
const xraySum = "h1:mbtNbmqqD/QCE2/1yipnlUbZ18NvJnhp5PTjBeUA4kI="
const xrayTree = "f8008702b68f9a7e74864e4d04b0b96b961588cd362fa766f69b61e816063616"
const rendrVersion = "v0.0.0-20260827055616-85034f14c5e1"
const rendrSum = "h1:oG/qZ9wNYlgd10D3dEKCOxlirAvgQjr34L3EhyoBq6E="
const rendrTree = "15596f6c1e2fd7537c7350fa6dbe5fb53c59c4a3dd53e83d561778f2045b9979"
const rendrPatch = "573dc953db79f05dba4e175bbbf5a0dc816f8cf282047c31267f9f199544cb92"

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
	if json.Unmarshal(raw, &file) != nil || len(file.Replace) != 2 {
		return fmt.Errorf("unexpected module replacement set")
	}
	approved := map[string]string{"github.com/xtls/xray-core": "./third_party/xray-core", "github.com/FrankoonG/rendr": "./third_party/rendr"}
	seen := map[string]bool{}
	for _, replacement := range file.Replace {
		if seen[replacement.Old.Path] || replacement.Old.Version != "" || replacement.New.Version != "" || approved[replacement.Old.Path] != replacement.New.Path {
			return fmt.Errorf("unapproved module replacement")
		}
		seen[replacement.Old.Path] = true
	}
	versions := map[string]string{"github.com/xtls/xray-core": xrayVersion, "github.com/FrankoonG/rendr": rendrVersion}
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
	for _, line := range []string{"github.com/xtls/xray-core " + xrayVersion + " " + xraySum, "github.com/FrankoonG/rendr " + rendrVersion + " " + rendrSum} {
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
	raw, err := os.ReadFile("third_party/rendr.source.json")
	if err != nil {
		fail(err)
	}
	var manifest sourceManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != "xtier-effective-module-source/v1" || manifest.Module != "github.com/FrankoonG/rendr" || manifest.PatchPath != "third_party/rendr-instance-id.patch" {
		fail(fmt.Errorf("invalid Rendr source manifest"))
	}
	if manifest.Kind != "local-modified-snapshot" || manifest.BaseVersion != rendrVersion || manifest.BaseCommit != "85034f14c5e1dd8c5ab8e5a65276d4472a2a961f" || manifest.BaseSum != rendrSum || manifest.TreeSHA256 != rendrTree || manifest.PatchSHA256 != rendrPatch || manifest.Count != 519 {
		fail(fmt.Errorf("Rendr manifest differs from the approved source lock"))
	}
	patch, _, err := fileHash(manifest.PatchPath)
	if err != nil || patch != manifest.PatchSHA256 {
		fail(fmt.Errorf("Rendr patch digest mismatch"))
	}
	files, rendrHash, err := tree("third_party/rendr")
	if err != nil {
		fail(err)
	}
	if len(files) != manifest.Count || len(manifest.Files) != manifest.Count || rendrHash != manifest.TreeSHA256 {
		fail(fmt.Errorf("Rendr tree inventory mismatch"))
	}
	seen := map[string]bool{}
	for _, record := range manifest.Files {
		actual, ok := files[record.Path]
		if !ok || seen[record.Path] || actual != record {
			fail(fmt.Errorf("Rendr source file mismatch"))
		}
		seen[record.Path] = true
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
	provenance := map[string]any{"go_image": *goImage, "runtime_image": *runtimeImage, "rendr_base_version": rendrVersion, "rendr_base_commit": manifest.BaseCommit, "rendr_base_sum": rendrSum, "rendr_source_kind": manifest.Kind, "rendr_tree_sha256": rendrHash, "xray_base_version": xrayVersion, "xray_base_sum": xraySum, "xray_tree_sha256": xrayHash, "rendr_patch_sha256": patch, "release_qualified": false}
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
