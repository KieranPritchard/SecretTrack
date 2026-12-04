package store

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenCreatesPrivateDatabaseAndPersistsSalt(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(directory, "secrettrack.db")

	firstStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	firstFingerprint := firstStore.Fingerprint("example-secret")

	if runtime.GOOS != "windows" {
		directoryInfo, err := os.Stat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if got := directoryInfo.Mode().Perm(); got != 0o700 {
			t.Errorf("database directory permissions = %04o, want 0700", got)
		}

		databaseInfo, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := databaseInfo.Mode().Perm(); got != 0o600 {
			t.Errorf("database permissions = %04o, want 0600", got)
		}
	}

	if err := firstStore.Close(); err != nil {
		t.Fatal(err)
	}

	reopenedStore, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedStore.Close()
	if got := reopenedStore.Fingerprint("example-secret"); got != firstFingerprint {
		t.Fatalf("fingerprint after reopen = %q, want %q", got, firstFingerprint)
	}

	otherStore, err := Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer otherStore.Close()
	if got := otherStore.Fingerprint("example-secret"); got == firstFingerprint {
		t.Fatal("separate databases unexpectedly produced the same salted fingerprint")
	}
}
