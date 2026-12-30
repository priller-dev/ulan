// Package config stores the user's profiles. It never stores secrets.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"ulan/internal/vpn"
)

type File struct {
	Profiles []vpn.Profile `json:"profiles"`
}

func Path(home string) string {
	return filepath.Join(home, ".config", "ulan", "profiles.json")
}

func Load(path string) (File, error) {
	var f File
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for _, p := range f.Profiles {
		if err := p.Validate(); err != nil {
			return f, fmt.Errorf("%s: %w", path, err)
		}
		if seen[p.Name] {
			return f, fmt.Errorf("%s: profile %q appears twice", path, p.Name)
		}
		seen[p.Name] = true
	}
	return f, nil
}

func Save(path string, f File) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(b, '\n'))
}

// WriteAtomic replaces path in one step, so a crash never leaves half a file.
func WriteAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (f File) Find(name string) (vpn.Profile, bool) {
	i := slices.IndexFunc(f.Profiles, func(p vpn.Profile) bool { return p.Name == name })
	if i < 0 {
		return vpn.Profile{}, false
	}
	return f.Profiles[i], true
}
