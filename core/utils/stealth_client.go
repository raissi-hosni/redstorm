package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"
)

// StealthConfig holds configuration for StealthClient
type StealthConfig struct {
	Socks5Addr        string
	Timeout           time.Duration
	DialTimeout       time.Duration
	TLSHandshake      time.Duration
	RespHeaderTimeout time.Duration
	IdleConnTimeout   time.Duration
	MaxConnsPerHost   int
	DisableKeepAlives bool
	SkipTLSVerify     bool

	RotateUserAgents []string
	TLSFingerprints  []*utls.ClientHelloID
	EnableCookieJar  bool

	MaxRetries          int
	BackoffMin          time.Duration
	BackoffMax          time.Duration
	RetryOnHTTPStatus   []int
	RetryOnNetworkError bool

	MaxBodyBytes int64
}

// StealthClient wraps an HTTP client with stealth features
type StealthClient struct {
	httpc     *http.Client
	cfg       StealthConfig
	uaRotator *sync.Pool
	randSrc   *rand.Rand
}

// NewStealthClient initializes a new StealthClient
func NewStealthClient(ctx context.Context, cfg StealthConfig) (*StealthClient, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 7 * time.Second
	}
	if cfg.TLSHandshake == 0 {
		cfg.TLSHandshake = 7 * time.Second
	}
	if cfg.RespHeaderTimeout == 0 {
		cfg.RespHeaderTimeout = 12 * time.Second
	}
	if cfg.IdleConnTimeout == 0 {
		cfg.IdleConnTimeout = 45 * time.Second
	}
	if cfg.MaxConnsPerHost == 0 {
		cfg.MaxConnsPerHost = 16
	}
	if cfg.BackoffMin == 0 {
		cfg.BackoffMin = 250 * time.Millisecond
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 2 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}

	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))
	var uaPool *sync.Pool
	if len(cfg.RotateUserAgents) > 0 {
		uaPool = &sync.Pool{
			New: func() interface{} {
				return cfg.RotateUserAgents[rnd.Intn(len(cfg.RotateUserAgents))]
			},
		}
	}

	// Create SOCKS5 proxy dialer
	dialer, err := proxy.SOCKS5("tcp", cfg.Socks5Addr, nil, &net.Dialer{Timeout: cfg.DialTimeout})
	if err != nil {
		return nil, fmt.Errorf("failed to create SOCKS5 dialer: %w", err)
	}

	transport := &http.Transport{
		DialContext:           dialer.(proxy.ContextDialer).DialContext,
		DisableKeepAlives:     cfg.DisableKeepAlives,
		MaxConnsPerHost:       cfg.MaxConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshake,
		ResponseHeaderTimeout: cfg.RespHeaderTimeout,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: cfg.SkipTLSVerify},
	}

	var jar http.CookieJar
	if cfg.EnableCookieJar {
		jar, _ = cookiejar.New(nil)
	}

	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		Jar:       jar,
	}

	return &StealthClient{
		httpc:     client,
		cfg:       cfg,
		uaRotator: uaPool,
		randSrc:   rnd,
	}, nil
}

// Client returns the underlying *http.Client
func (s *StealthClient) Client() *http.Client {
	return s.httpc
}

// Close closes idle connections
func (s *StealthClient) Close() {
	if t, ok := s.httpc.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

// DoWithRetry executes request with UA rotation and retry logic
func (s *StealthClient) DoWithRetry(ctx context.Context, req *http.Request) (*http.Response, error) {
	attempts := s.cfg.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}

	var lastResp *http.Response
	var lastErr error

	for i := 0; i < attempts; i++ {
		if s.uaRotator != nil {
			ua := s.uaRotator.Get().(string)
			req.Header.Set("User-Agent", ua)
			s.uaRotator.Put(ua)
		}

		cloned := req.Clone(ctx)
		if i > 0 && cloned.GetBody != nil {
			if newBody, err := cloned.GetBody(); err == nil {
				cloned.Body = newBody
			}
		}

		resp, err := s.httpc.Do(cloned)
		if err == nil {
			if s.cfg.MaxBodyBytes > 0 && resp.Body != nil {
				resp.Body = io.NopCloser(io.LimitReader(resp.Body, s.cfg.MaxBodyBytes))
			}

			if shouldRetry(resp.StatusCode, s.cfg.RetryOnHTTPStatus) {
				drainAndClose(resp.Body)
				lastResp = resp
				lastErr = fmt.Errorf("retryable HTTP status: %d", resp.StatusCode)
				goto retry
			}
			return resp, nil
		}

		lastErr = err
		if resp != nil {
			lastResp = resp
			drainAndClose(resp.Body)
		}

		if s.cfg.RetryOnNetworkError && isNetworkError(err) {
			goto retry
		}
		return resp, err

	retry:
		if i < attempts-1 {
			wait := jitter(s.cfg.BackoffMin, s.cfg.BackoffMax, s.randSrc)
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}

	if lastResp != nil {
		return lastResp, lastErr
	}
	return nil, lastErr
}

func shouldRetry(status int, retryCodes []int) bool {
	for _, code := range retryCodes {
		if status == code {
			return true
		}
	}
	return false
}

func isNetworkError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr)
}

func drainAndClose(r io.ReadCloser) {
	if r != nil {
		io.Copy(io.Discard, r)
		r.Close()
	}
}

func jitter(min, max time.Duration, rnd *rand.Rand) time.Duration {
	delta := max - min
	if delta <= 0 {
		return min
	}
	return min + time.Duration(rnd.Int63n(int64(delta)))
}

