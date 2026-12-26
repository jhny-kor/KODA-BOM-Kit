// Package filehash streams model artifact digests through a single reusable
// buffer and optionally authenticates completed-file checkpoints.
package filehash

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const maxInMemoryFiles = 16384

const (
	SourceRead    = "full-read"
	SourceSession = "same-scan"
	SourceCache   = "authenticated-cache"
)

type Identity struct {
	Device uint64   `json:"device"`
	Inode  uint64   `json:"inode"`
	Size   int64    `json:"size"`
	MTime  [2]int64 `json:"mtime"`
	CTime  [2]int64 `json:"ctime"`
}

type Progress struct {
	Label       string
	Read, Total int64
	Source      string
	ETA         time.Duration // zero when not yet estimated, reused, or finished
}

type Options struct {
	BufferBytes    int
	CPUPercent     int
	BytesPerSecond int64
	Progress       func(Progress)
	Cache          *Cache
}

type Session struct {
	mu        sync.Mutex
	opts      Options
	buffer    []byte
	completed map[Identity]string
}

type Result struct {
	SHA256 string
	Source string
}

func New(opts Options) (*Session, error) {
	if opts.BufferBytes < 4096 || opts.BufferBytes > 64<<20 ||
		opts.CPUPercent < 1 || opts.CPUPercent > 100 || opts.BytesPerSecond < 0 {
		return nil, fmt.Errorf("invalid model hash limits")
	}
	return &Session{opts: opts, completed: map[Identity]string{}}, nil
}

// Hash uses the already opened, admitted file. The locator must reopen the
// same allowed path without following newly introduced symbolic links.
func (s *Session) Hash(ctx context.Context, f *os.File, before os.FileInfo, locator func() (os.FileInfo, error), label string) (Result, error) {
	if before == nil || !before.Mode().IsRegular() || before.Size() < 0 {
		return Result{}, fmt.Errorf("model artifact must be a regular file")
	}
	strict := s != nil
	if !strict {
		s = &Session{opts: Options{BufferBytes: 32 << 10, CPUPercent: 100}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	id, supported := identityOf(before)
	if strict && !supported {
		return Result{}, fmt.Errorf("model hashing requires device, inode, mtime and ctime support")
	}
	check := func() error {
		after, err := f.Stat()
		if err != nil || !sameFile(before, after) {
			return fmt.Errorf("model artifact changed during hashing")
		}
		atPath, err := locator()
		if err != nil || !sameFile(before, atPath) {
			return fmt.Errorf("model artifact path changed during hashing")
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return Result{}, err
	}
	if sum := s.completed[id]; supported && sum != "" {
		s.notify(Progress{Label: label, Total: id.Size, Source: SourceSession})
		return Result{SHA256: sum, Source: SourceSession}, nil
	}
	cacheable := supported && s.opts.Cache != nil && cacheableFS(f)
	if cacheable {
		if sum := s.opts.Cache.lookup(id, time.Now()); sum != "" {
			if err := check(); err != nil {
				return Result{}, err
			}
			s.notify(Progress{Label: label, Total: id.Size, Source: SourceCache})
			return Result{SHA256: sum, Source: SourceCache}, nil
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Result{}, err
	}
	if s.buffer == nil {
		size := s.opts.BufferBytes
		if rate := s.opts.BytesPerSecond; rate > 0 {
			// Keep short reads at low rates so progress and cancellation
			// do not depend on the configured maximum buffer size.
			size = int(min(int64(size), max(4096, rate/4)))
		}
		s.buffer = make([]byte, size)
	}
	digest, err := s.stream(ctx, f, before.Size(), label)
	if err != nil {
		return Result{}, err
	}
	if err := check(); err != nil {
		return Result{}, err
	}
	if cacheable {
		if err := s.opts.Cache.save(id, digest, time.Now()); err != nil {
			// The digest of bytes just read remains valid. Callers surface
			// checkpoint failure separately from observed content.
			s.notify(Progress{Label: label, Read: id.Size, Total: id.Size, Source: "checkpoint-unavailable"})
		}
	}
	if supported {
		s.remember(id, digest)
	}
	s.notify(Progress{Label: label, Read: before.Size(), Total: before.Size(), Source: SourceRead})
	return Result{SHA256: digest, Source: SourceRead}, nil
}

func sameFile(before, after os.FileInfo) bool {
	if after == nil || !after.Mode().IsRegular() || !os.SameFile(before, after) ||
		before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return false
	}
	a, hasA := identityOf(before)
	b, hasB := identityOf(after)
	return hasA == hasB && (!hasA || a == b)
}

func (s *Session) remember(id Identity, sum string) {
	if s.completed != nil && len(s.completed) < maxInMemoryFiles {
		s.completed[id] = sum
	}
}

func (s *Session) notify(p Progress) {
	if s.opts.Progress != nil {
		s.opts.Progress(p)
	}
}

func (s *Session) stream(ctx context.Context, r io.Reader, total int64, label string) (string, error) {
	h := sha256.New()
	begin := time.Now()
	last := begin
	s.notify(Progress{Label: label, Total: total})
	var read int64
	for read < total {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		active := time.Now()
		n, err := io.ReadFull(r, s.buffer[:min(total-read, int64(len(s.buffer)))])
		if err != nil {
			return "", err
		}
		_, _ = h.Write(s.buffer[:n])
		read += int64(n)
		if err := s.pace(ctx, n, time.Since(active)); err != nil {
			return "", err
		}
		if now := time.Now(); now.Sub(last) >= time.Second && read < total {
			last = now
			eta := time.Duration(float64(now.Sub(begin)) * float64(total-read) / float64(read))
			s.notify(Progress{Label: label, Read: read, Total: total, ETA: max(eta, 0)})
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// The active read+hash duration is an upper bound on work done by this
// single worker. The pacing averages a bounded buffer burst over each block.
func (s *Session) pace(ctx context.Context, n int, active time.Duration) error {
	elapsed := active
	if s.opts.CPUPercent != 100 {
		elapsed = active / time.Duration(s.opts.CPUPercent) * 100
	}
	if rate := s.opts.BytesPerSecond; rate > 0 {
		elapsed = max(elapsed, time.Duration(int64(n)*int64(time.Second)/rate))
	}
	if elapsed <= active {
		return ctx.Err()
	}
	timer := time.NewTimer(elapsed - active)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
