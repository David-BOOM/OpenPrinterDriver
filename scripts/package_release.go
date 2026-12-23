//go:build ignore

// package_release builds and packages OpenPrinterDriver release archives for all
// 6 supported CGO_ENABLED=0 OS/arch targets along with SHA256SUMS.txt.
//
// Usage:
//
//	go run scripts/package_release.go --version 0.1.0 --out dist/release
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type target struct {
	goos   string
	goarch string
	ext    string // ".zip" or ".tar.gz"
}

type archiveEntry struct {
	name    string
	srcPath string
	mode    int64
	checkLF bool
}

var targets = []target{
	{goos: "windows", goarch: "amd64", ext: ".zip"},
	{goos: "windows", goarch: "arm64", ext: ".zip"},
	{goos: "darwin", goarch: "amd64", ext: ".tar.gz"},
	{goos: "darwin", goarch: "arm64", ext: ".tar.gz"},
	{goos: "linux", goarch: "amd64", ext: ".tar.gz"},
	{goos: "linux", goarch: "arm64", ext: ".tar.gz"},
}

func main() {
	rawVersion := flag.String("version", "0.1.0", "Release version (leading 'v' optional)")
	outDir := flag.String("out", filepath.Join("dist", "release"), "Output directory for archives and SHA256SUMS.txt")
	flag.Parse()

	ver := strings.TrimPrefix(strings.TrimSpace(*rawVersion), "v")
	if ver == "" {
		fatalf("version must not be empty")
	}
	if strings.ContainsAny(ver, `/\ `) {
		fatalf("invalid version %q", ver)
	}
	tag := "v" + ver

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatalf("create output dir %s: %v", *outDir, err)
	}

	tmpDir, err := os.MkdirTemp("", "openprinterd-release-*")
	if err != nil {
		fatalf("create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	var archiveNames []string
	for _, t := range targets {
		archiveName := fmt.Sprintf("openprinterd-%s-%s-%s%s", tag, t.goos, t.goarch, t.ext)
		rootDir := fmt.Sprintf("openprinterd-%s-%s-%s", tag, t.goos, t.goarch)
		binName := "openprinterd"
		if t.goos == "windows" {
			binName = "openprinterd.exe"
		}
		binPath := filepath.Join(tmpDir, fmt.Sprintf("%s-%s-%s", t.goos, t.goarch, binName))

		fmt.Printf("Building %s/%s -> %s\n", t.goos, t.goarch, archiveName)
		ldflags := fmt.Sprintf("-s -w -X main.AppVersion=%s", ver)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", binPath, "./cmd/openprinterd")
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0",
			"GOOS="+t.goos,
			"GOARCH="+t.goarch,
		)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fatalf("build %s/%s failed: %v", t.goos, t.goarch, err)
		}

		var entries []archiveEntry
		if t.goos == "windows" {
			entries = []archiveEntry{
				{name: binName, srcPath: binPath, mode: 0o755},
				{name: "install.ps1", srcPath: filepath.Join("scripts", "install.ps1"), mode: 0o644},
				{name: "uninstall.ps1", srcPath: filepath.Join("scripts", "uninstall.ps1"), mode: 0o644},
				{name: "README.md", srcPath: "README.md", mode: 0o644},
				{name: "LICENSE", srcPath: "LICENSE", mode: 0o644},
				{name: "NOTICE", srcPath: "NOTICE", mode: 0o644},
			}
		} else {
			entries = []archiveEntry{
				{name: binName, srcPath: binPath, mode: 0o755},
				{name: "install.sh", srcPath: filepath.Join("scripts", "install.sh"), mode: 0o755, checkLF: true},
				{name: "uninstall.sh", srcPath: filepath.Join("scripts", "uninstall.sh"), mode: 0o755, checkLF: true},
				{name: "README.md", srcPath: "README.md", mode: 0o644},
				{name: "LICENSE", srcPath: "LICENSE", mode: 0o644},
				{name: "NOTICE", srcPath: "NOTICE", mode: 0o644},
			}
		}

		dstPath := filepath.Join(*outDir, archiveName)
		if t.ext == ".zip" {
			err = writeZip(dstPath, rootDir, entries)
		} else {
			err = writeTarGz(dstPath, rootDir, entries)
		}
		if err != nil {
			fatalf("package %s: %v", archiveName, err)
		}
		if err := os.Remove(binPath); err != nil {
			fatalf("remove temp binary %s: %v", binPath, err)
		}
		archiveNames = append(archiveNames, archiveName)
	}

	slices.Sort(archiveNames)
	var sums strings.Builder
	for _, name := range archiveNames {
		digest, err := sha256File(filepath.Join(*outDir, name))
		if err != nil {
			fatalf("hash %s: %v", name, err)
		}
		fmt.Fprintf(&sums, "%s  %s\n", digest, name)
	}
	sumsPath := filepath.Join(*outDir, "SHA256SUMS.txt")
	if err := os.WriteFile(sumsPath, []byte(sums.String()), 0o644); err != nil {
		fatalf("write %s: %v", sumsPath, err)
	}
	fmt.Printf("Done: %d archives + SHA256SUMS.txt written to %s\n", len(archiveNames), *outDir)
}

func readChecked(e archiveEntry) ([]byte, os.FileInfo, error) {
	info, err := os.Stat(e.srcPath)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(e.srcPath)
	if err != nil {
		return nil, nil, err
	}
	if e.checkLF && bytes.ContainsRune(data, '\r') {
		return nil, nil, fmt.Errorf("%s contains CRLF (CR byte found); Unix shell scripts must use pure LF", e.srcPath)
	}
	return data, info, nil
}

func writeZip(dstPath, rootDir string, entries []archiveEntry) error {
	f, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	for _, e := range entries {
		data, info, err := readChecked(e)
		if err != nil {
			_ = zw.Close()
			return err
		}
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			_ = zw.Close()
			return err
		}
		hdr.Name = rootDir + "/" + e.name
		hdr.Method = zip.Deflate
		hdr.SetMode(os.FileMode(e.mode))
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := w.Write(data); err != nil {
			_ = zw.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func writeTarGz(dstPath, rootDir string, entries []archiveEntry) error {
	f, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gw)

	for _, e := range entries {
		data, info, err := readChecked(e)
		if err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return err
		}
		hdr := &tar.Header{
			Name:     rootDir + "/" + e.name,
			Mode:     e.mode,
			Size:     int64(len(data)),
			ModTime:  info.ModTime().UTC(),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	return f.Close()
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "package_release: "+format+"\n", args...)
	os.Exit(1)
}
