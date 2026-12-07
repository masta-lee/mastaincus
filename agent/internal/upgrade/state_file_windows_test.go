//go:build windows

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWindowsUpgradeStatePublicationDuringRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "active.json")
	if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
		t.Fatal(err)
	}
	var opened []*os.File
	var state map[string]string
	err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
		file, err := openRegularNoFollow(name)
		if err != nil {
			return nil, err
		}
		opened = append(opened, file)
		t.Cleanup(func() { _ = file.Close() })
		if len(opened) == 1 {
			// Publish through the actual writer AFTER the reader has opened the
			// old file. No sleeps or repeated attempts to win a timing race.
			if err := writeJSON(name, map[string]string{"phase": "ready"}); err != nil {
				_ = file.Close()
				return nil, fmt.Errorf("atomic publication while state reader is open: %w", err)
			}
			var info syscall.ByHandleFileInformation
			if err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info); err != nil {
				_ = file.Close()
				return nil, err
			}
			t.Logf("retired reader links=%d", info.NumberOfLinks)
		}
		return file, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if state["phase"] != "ready" || len(opened) != 2 {
		t.Fatalf("state publication did not reopen the validated current file: state=%v opens=%d", state, len(opened))
	}
	for _, file := range opened {
		if _, err := file.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
			t.Fatal("state reader retained an opened handle")
		}
	}
}

func TestWindowsUpgradeStateReaderReplacementBounds(t *testing.T) {
	for _, kind := range []string{"replacement-limit", "hard-link", "old-hard-link", "symlink", "directory", "empty", "oversized", "invalid-json", "trailing-json"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "active.json")
			if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
				t.Fatal(err)
			}
			var opened []*os.File
			var state map[string]string
			err := readJSONWithOpener(path, &state, func(name string) (*os.File, error) {
				file, err := openRegularNoFollow(name)
				if err != nil {
					return nil, err
				}
				opened = append(opened, file)
				t.Cleanup(func() { _ = file.Close() })
				if len(opened) != 1 && kind != "replacement-limit" {
					return file, nil
				}
				if kind == "old-hard-link" {
					if err = os.Link(name, name+".alias1"); err == nil {
						err = os.Link(name, name+".alias2")
					}
					if err == nil {
						err = os.WriteFile(name+".next", []byte(`{"phase":"ready"}`), 0600)
					}
					if err == nil {
						err = renameStateFile(name+".next", name)
					}
				} else {
					err = writeJSON(name, map[string]string{"phase": "ready"})
				}
				if err != nil {
					_ = file.Close()
					return nil, err
				}
				switch kind {
				case "hard-link":
					err = os.Link(name, name+".alias")
				case "symlink":
					if err = os.Rename(name, name+".target"); err == nil {
						err = os.Symlink(name+".target", name)
					}
					if errors.Is(err, syscall.ERROR_PRIVILEGE_NOT_HELD) {
						t.Skip("creating the controlled reparse point requires Windows developer mode or privilege")
					}
				case "directory":
					if err = os.Remove(name); err == nil {
						err = os.Mkdir(name, 0700)
					}
				case "empty":
					err = os.WriteFile(name, nil, 0600)
				case "oversized":
					err = os.WriteFile(name, make([]byte, maxStateBytes+1), 0600)
				case "invalid-json":
					err = os.WriteFile(name, []byte("not-json"), 0600)
				case "trailing-json":
					err = os.WriteFile(name, []byte(`{"phase":"ready"} {}`), 0600)
				}
				if err != nil {
					_ = file.Close()
					return nil, err
				}
				return file, nil
			})
			if err == nil || state["phase"] == "prepared" {
				t.Fatalf("unsafe or retired state was accepted: kind=%s state=%v err=%v", kind, state, err)
			}
			if kind == "replacement-limit" {
				if !errors.Is(err, errReplacedStateFile) || len(opened) != 3 || state != nil {
					t.Fatal("state replacement escaped its fixed attempt limit")
				}
			} else if len(opened) > 2 || kind == "old-hard-link" && len(opened) != 1 {
				t.Fatal("unsafe state triggered additional reopen attempts")
			}
			for _, file := range opened {
				if _, err := file.Read(make([]byte, 1)); !errors.Is(err, os.ErrClosed) {
					t.Fatal("state rejection retained an opened handle")
				}
			}
		})
	}
}

func TestWindowsUpgradeStatePublicationPreservesSharingAndReadOnlyRejection(t *testing.T) {
	for _, kind := range []string{"denied-sharing", "read-only"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "active.json")
			if err := writeJSON(path, map[string]string{"phase": "prepared"}); err != nil {
				t.Fatal(err)
			}
			if kind == "denied-sharing" {
				name, err := syscall.UTF16PtrFromString(path)
				if err != nil {
					t.Fatal(err)
				}
				handle, err := syscall.CreateFile(name, syscall.GENERIC_READ,
					syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING,
					syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = syscall.CloseHandle(handle) })
			} else {
				if err := os.Chmod(path, 0400); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(path, 0600) })
			}
			if err := writeJSON(path, map[string]string{"phase": "ready"}); err == nil {
				t.Fatal("publication bypassed denied sharing or the read-only target")
			}
			var state map[string]string
			if err := readJSON(path, &state); err != nil || state["phase"] != "prepared" {
				t.Fatalf("failed publication changed its original state: state=%v err=%v", state, err)
			}
		})
	}
}
