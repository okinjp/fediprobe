package fediprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Schema is the version of the Store's JSON (spec section 8).
const Schema = 1

// StoreFile is the JSON a FileStore keeps: {"schema": 1, "hosts": {...}}.
type StoreFile struct {
	Schema int               `json:"schema"`
	Hosts  map[string]Record `json:"hosts"`
}

// ReadStoreFile reads a store file. A file of the format before schema 1
// (a map of hosts at the top) reads as empty: it is a cache and is probed
// again. A newer schema is an error.
func ReadStoreFile(b []byte) (map[string]Record, error) {
	m := map[string]Record{}
	if len(bytes.TrimSpace(b)) == 0 {
		return m, nil
	}
	var head struct {
		Schema *int `json:"schema"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return nil, err
	}
	if head.Schema == nil {
		return m, nil // the old format
	}
	if *head.Schema != Schema {
		return nil, fmt.Errorf("fediprobe: store schema %d is not supported", *head.Schema)
	}
	var f StoreFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	for h, r := range f.Hosts {
		r.Cached = false
		m[h] = r
	}
	return m, nil
}

// WriteStoreFile writes records as a schema 1 store file.
func WriteStoreFile(m map[string]Record) ([]byte, error) {
	f := StoreFile{Schema: Schema, Hosts: map[string]Record{}}
	for h, r := range m {
		r.Cached = false
		f.Hosts[h] = r
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// clone is a deep copy (records share maps and slices otherwise).
func (r Record) clone() Record {
	b, err := json.Marshal(r)
	if err != nil {
		return r
	}
	var c Record
	if json.Unmarshal(b, &c) != nil {
		return r
	}
	c.Cached = r.Cached
	return c
}

// MemoryStore keeps Records in memory.
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]Record
}

func (s *MemoryStore) Get(_ context.Context, host string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.m[host]
	if !ok {
		return nil, nil
	}
	c := r.clone()
	return &c, nil
}

func (s *MemoryStore) Put(_ context.Context, rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]Record{}
	}
	rec = rec.clone()
	rec.Cached = false
	s.m[rec.Host] = rec
	return nil
}

func (s *MemoryStore) List(context.Context) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sorted(s.m), nil
}

// FileStore keeps Records in one JSON file (StoreFile), read and rewritten
// on every call: a small cache for a CLI or a single process, not a
// database. The PHP FileStore reads and writes the same file.
type FileStore struct {
	Path string
	mu   sync.Mutex
}

func (s *FileStore) load() (map[string]Record, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]Record{}, nil
	}
	if err != nil {
		return nil, err
	}
	return ReadStoreFile(b)
}

func (s *FileStore) Get(_ context.Context, host string) (*Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return nil, err
	}
	r, ok := m[host]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (s *FileStore) Put(_ context.Context, rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return err
	}
	m[rec.Host] = rec
	b, err := WriteStoreFile(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".fediprobe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}

func (s *FileStore) List(context.Context) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return nil, err
	}
	return sorted(m), nil
}

func sorted(m map[string]Record) []Record {
	out := make([]Record, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}
