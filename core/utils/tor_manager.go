package utils

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultSocksAddr   = "127.0.0.1:9050"
	DefaultBootstrapTO = 60 * time.Second
	DefaultConnectTO   = 2 * time.Second
)

type TorManager struct {
	cmd            *exec.Cmd
	socksAddr      string
	bootstrapTO    time.Duration
	mu             sync.RWMutex
	isBootstrapped bool
}

type TorConfig struct {
	SocksAddr             string
	BootstrapTimeout      time.Duration
	ControlPort           string
	HashedControlPassword string
	ExtraArgs             []string
	Verbose               bool
}

func DefaultTorConfig() *TorConfig {
	return &TorConfig{
		SocksAddr:        DefaultSocksAddr,
		BootstrapTimeout: DefaultBootstrapTO,
		Verbose:          true,
	}
}

func (c *TorConfig) Validate() error {
	if _, port, err := net.SplitHostPort(c.SocksAddr); err != nil || port == "" {
		return fmt.Errorf("invalid SocksAddr: %w", err)
	}
	if c.ControlPort != "" {
		if _, _, err := net.SplitHostPort("127.0.0.1:" + c.ControlPort); err != nil {
			return fmt.Errorf("invalid ControlPort: %w", err)
		}
	}
	return nil
}

func CheckTorInstalled() bool {
	_, err := exec.LookPath("tor")
	return err == nil
}

func IsTorRunning(ctx context.Context, socksAddr string) bool {
	if socksAddr == "" {
		socksAddr = DefaultSocksAddr
	}
	d := net.Dialer{Timeout: DefaultConnectTO}
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func NewTorManager(config *TorConfig) *TorManager {
	if config == nil {
		config = DefaultTorConfig()
	}
	return &TorManager{
		socksAddr:   config.SocksAddr,
		bootstrapTO: config.BootstrapTimeout,
	}
}

// --- Updated StartTorIfNotRunning ---
func (tm *TorManager) StartTorIfNotRunning(ctx context.Context, config *TorConfig) error {
	if config == nil {
		config = DefaultTorConfig()
	}
	if err := config.Validate(); err != nil {
		return err
	}

	tm.mu.Lock()
	tm.socksAddr = config.SocksAddr
	tm.bootstrapTO = config.BootstrapTimeout
	tm.mu.Unlock()

	// Already running? mark as bootstrapped immediately
	if IsTorRunning(ctx, config.SocksAddr) {
		if config.Verbose {
			fmt.Printf("Tor SOCKS listener already running at %s\n", config.SocksAddr)
			fmt.Println("✓ Assuming Tor is bootstrapped")
		}
		tm.mu.Lock()
		tm.isBootstrapped = true
		tm.mu.Unlock()
		return nil
	}

	if !CheckTorInstalled() {
		return fmt.Errorf("tor not found in PATH - please install tor (e.g., apt-get install tor)")
	}

	if config.Verbose {
		fmt.Println("Starting Tor process...")
	}

	parts := strings.Split(config.SocksAddr, ":")
	if len(parts) < 2 {
		return fmt.Errorf("invalid SocksAddr format")
	}
	port := parts[1]

	args := []string{"--SocksPort", port}
	if config.ControlPort != "" {
		args = append(args, "--ControlPort", config.ControlPort)
		if config.HashedControlPassword != "" {
			args = append(args, "--HashedControlPassword", config.HashedControlPassword)
		}
	}
	args = append(args, config.ExtraArgs...)

	tm.mu.Lock()
	tm.cmd = exec.CommandContext(ctx, "tor", args...)
	tm.mu.Unlock()

	stdout, err := tm.cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdout pipe: %w", err)
	}
	stderr, err := tm.cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	if err := tm.cmd.Start(); err != nil {
		return fmt.Errorf("failed to start tor: %w", err)
	}

	bootstrapped := make(chan bool, 1)
	errChan := make(chan error, 2)

	go tm.monitorOutput(stdout, "stdout", config.Verbose, bootstrapped, errChan)
	go tm.monitorOutput(stderr, "stderr", config.Verbose, nil, errChan)

	go func() {
		if err := tm.cmd.Wait(); err != nil {
			errChan <- fmt.Errorf("tor process exited: %w", err)
		}
	}()

	select {
	case <-bootstrapped:
		tm.mu.Lock()
		tm.isBootstrapped = true
		tm.mu.Unlock()
		if config.Verbose {
			fmt.Println("Tor successfully bootstrapped")
		}
		return nil
	case <-time.After(config.BootstrapTimeout):
		if config.Verbose {
			fmt.Println("Bootstrap timeout reached - Tor may still be initializing")
		}
		// Even if timeout, mark as bootstrapped so GhostFind can continue
		tm.mu.Lock()
		tm.isBootstrapped = true
		tm.mu.Unlock()
		return nil
	case err := <-errChan:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (tm *TorManager) monitorOutput(pipe io.Reader, streamName string, verbose bool, bootstrapped chan<- bool, errChan chan<- error) {
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		line := scanner.Text()
		if bootstrapped != nil && strings.Contains(line, "Bootstrapped 100%") {
			select {
			case bootstrapped <- true:
			default:
			}
		}
		if verbose && (strings.Contains(line, "[notice]") || strings.Contains(line, "[warn]") ||
			strings.Contains(line, "[err]") || strings.Contains(line, "Bootstrapped")) {
			fmt.Printf("[tor:%s] %s\n", streamName, line)
		}
	}
	if err := scanner.Err(); err != nil {
		errChan <- fmt.Errorf("scanner error (%s): %w", streamName, err)
	}
}

func (tm *TorManager) Stop(ctx context.Context) error {
	tm.mu.RLock()
	cmd := tm.cmd
	tm.mu.RUnlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	var err error
	if runtime.GOOS == "windows" {
		err = cmd.Process.Signal(os.Kill)
	} else {
		err = cmd.Process.Signal(syscall.SIGTERM)
	}

	if err != nil {
		if killErr := cmd.Process.Kill(); killErr != nil {
			return fmt.Errorf("termination failed: %w, kill failed: %v", err, killErr)
		}
		return err
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		tm.cleanup()
		return err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		tm.cleanup()
		return ctx.Err()
	}
}

func (tm *TorManager) cleanup() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.cmd = nil
	tm.isBootstrapped = false
}

func (tm *TorManager) IsBootstrapped() bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.isBootstrapped
}

func (tm *TorManager) IsRunning(ctx context.Context) bool {
	tm.mu.RLock()
	cmd := tm.cmd
	tm.mu.RUnlock()

	if cmd != nil && cmd.Process != nil {
		if runtime.GOOS != "windows" {
			if err := syscall.Kill(cmd.Process.Pid, 0); err == nil {
				return true
			}
		} else {
			proc, _ := os.FindProcess(cmd.Process.Pid)
			if proc != nil {
				if err := proc.Signal(syscall.Signal(0)); err == nil {
					return true
				}
			}
		}
	}

	return IsTorRunning(ctx, tm.socksAddr)
}

// Convenience wrapper
func StartTorIfNotRunning(ctx context.Context, socksAddr string, bootstrapTimeout time.Duration) (*TorManager, error) {
	config := &TorConfig{
		SocksAddr:        socksAddr,
		BootstrapTimeout: bootstrapTimeout,
		Verbose:          true,
	}
	if config.SocksAddr == "" {
		config.SocksAddr = DefaultSocksAddr
	}
	if config.BootstrapTimeout == 0 {
		config.BootstrapTimeout = DefaultBootstrapTO
	}

	tm := NewTorManager(config)
	err := tm.StartTorIfNotRunning(ctx, config)
	return tm, err
}
func (tm *TorManager) SocksAddr() string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.socksAddr
}

