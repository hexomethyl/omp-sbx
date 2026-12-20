package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Two flock-based locks coordinate runs with `omp-sbx clean`:
//
//   - state.lock: every run holds it shared from before it creates anything
//     until its teardown ends. clean's global garbage collection (firewall
//     slots without networks, the firewall base, stray run dirs) needs it
//     exclusively, so it can never remove state of a run that is starting.
//   - runs/<id>/lock: held exclusively by the run's omp-sbx process. A run
//     with networks but a free lock has lost its process (crash, SIGKILL);
//     clean reaps it even while other runs are active.

func openLock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
}

func flock(path string, how int) (*os.File, error) {
	f, err := openLock(path)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func stateLockPath(cfg *Config) string { return filepath.Join(cfg.Home, "state.lock") }

// lockActive marks a run as active, waiting while clean garbage-collects.
func lockActive(ctx context.Context, cfg *Config) (*os.File, error) {
	for {
		f, err := flock(stateLockPath(cfg), syscall.LOCK_SH|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("state lock: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// lockIdle takes the state lock exclusively if no run is active.
func lockIdle(cfg *Config) (*os.File, bool, error) {
	f, err := flock(stateLockPath(cfg), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("state lock: %w", err)
	}
	return f, true, nil
}

// lockRun takes the run's ownership lock (runs/<id>/lock).
func lockRun(dir string) (*os.File, error) {
	f, err := flock(filepath.Join(dir, "lock"), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		return nil, fmt.Errorf("lock run: %w", err)
	}
	return f, nil
}

// runOwned reports whether a live omp-sbx process holds the run's lock.
func runOwned(dir string) bool {
	f, err := os.Open(filepath.Join(dir, "lock"))
	if err != nil {
		return false
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Is(err, syscall.EWOULDBLOCK)
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false
}
