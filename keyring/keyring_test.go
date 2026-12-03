package keyring

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"github.com/adrg/xdg"
)

func setup(t *testing.T) {
	t.Helper()
	oldDataHome := xdg.DataHome
	t.Cleanup(func() { xdg.DataHome = oldDataHome })
	xdg.DataHome = t.TempDir()
}

func TestGenerate_InvalidName(t *testing.T) {
	setup(t)
	for _, name := range []string{".", "..", "../escaped", "nested/key", `nested\key`, "/absolute"} {
		t.Run(name, func(t *testing.T) {
			if _, err := Generate(name); err == nil {
				t.Fatalf("accepted invalid name %q", name)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(xdg.DataHome, "cryptree", "escaped.key")); !os.IsNotExist(err) {
		t.Fatalf("unexpected escaped key: %v", err)
	}
}

func TestGenerate_DanglingSymlink(t *testing.T) {
	setup(t)
	dir, err := KeysDir()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.Symlink(target, filepath.Join(dir, "linked.key")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Generate("linked"); err == nil {
		t.Fatal("expected existing symlink to be rejected")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("symlink target was created: %v", err)
	}
}

func TestGenerate_ConcurrentSameName(t *testing.T) {
	setup(t)
	const count = 16
	results := make(chan *age.HybridIdentity, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			<-start
			id, err := Generate("shared")
			if err == nil {
				results <- id
			}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatalf("want one successful creation, got %d", len(results))
	}
	winner := <-results
	keys, err := PublicKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != winner.Recipient().String() {
		t.Fatalf("stored key does not match successful creation: %v", keys)
	}
}

func TestGenerate_CustomName(t *testing.T) {
	setup(t)
	id, err := Generate("mykey")
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := KeysDir()
	path := filepath.Join(dir, "mykey.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("want 0600, got %o", perm)
	}
	if _, err := age.ParseHybridRecipient(id.Recipient().String()); err != nil {
		t.Fatalf("expected a hybrid public key: %v", err)
	}
}

func TestGenerate_EmptyName(t *testing.T) {
	setup(t)
	id, err := Generate("")
	if err != nil {
		t.Fatal(err)
	}
	pub := id.Recipient().String()
	expectedName := strings.TrimPrefix(pub, "age1pq1")[:16]
	dir, _ := KeysDir()
	path := filepath.Join(dir, expectedName+".key")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected file %s to exist: %v", path, err)
	}
}

func TestGenerate_DuplicateName(t *testing.T) {
	setup(t)
	if _, err := Generate("dup"); err != nil {
		t.Fatal(err)
	}
	_, err := Generate("dup")
	if err == nil {
		t.Fatal("expected error for duplicate name")
	}
}

func TestLoadAll(t *testing.T) {
	setup(t)
	id1, err := Generate("k1")
	if err != nil {
		t.Fatal(err)
	}
	id2, err := Generate("k2")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("want 2 identities, got %d", len(ids))
	}
	pubs := map[string]bool{
		id1.Recipient().String(): true,
		id2.Recipient().String(): true,
	}
	for _, id := range ids {
		hybrid, ok := id.(*age.HybridIdentity)
		if !ok {
			t.Fatalf("want hybrid identity, got %T", id)
		}
		pub := hybrid.Recipient().String()
		if !pubs[pub] {
			t.Fatalf("unexpected key %s", pub)
		}
		delete(pubs, pub)
	}
}

func TestPublicKeys(t *testing.T) {
	setup(t)
	hybrid, err := Generate("hybrid")
	if err != nil {
		t.Fatal(err)
	}
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := KeysDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "classical.key"), []byte(classical.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	keys, err := PublicKeys()
	if err != nil {
		t.Fatal(err)
	}
	hybridKey, classicalKey := hybrid.Recipient().String(), classical.Recipient().String()
	if len(keys) != 2 || !slices.Contains(keys, hybridKey) || !slices.Contains(keys, classicalKey) {
		t.Fatalf("want both hybrid and classical keys, got %v", keys)
	}
}

func TestKeysDir_Permissions(t *testing.T) {
	setup(t)
	dir, err := KeysDir()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0700 {
		t.Fatalf("want 0700, got %o", perm)
	}
}
