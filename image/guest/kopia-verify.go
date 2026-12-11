// The SSO operator service has exactly one native operation. The root custodian
// arms it out of band; the browser never supplies a password or command argument.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sync"
	"syscall"
	"time"
)

const authority = "kopia.p0.home.arpa"
const custody = "/run/p0-kopia-custody/password"
const audit = "/run/p0-kopia-op/verified"
const socket = "/run/p0-kopia-op/operator.sock"
const task = "/usr/libexec/p0/kopia-task"

var subject = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var passwordPattern = regexp.MustCompile(`^[a-f0-9]{64}\n$`)
var errDisarmed = errors.New("verification not armed")

type receipt struct {
	Verification string `json:"verification,omitempty"`
	Status       string `json:"status"`
}
type console struct {
	mu     sync.Mutex
	result receipt
	verify func(string) error
	last   time.Time
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
	if r.Host != authority || len(r.Header.Values("X-Webservices-SSO-Subject")) != 1 || !subject.MatchString(r.Header.Get("X-Webservices-SSO-Subject")) {
		http.Error(w, "Operator session required.", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == "GET" && r.RequestURI == "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><title>Kopia repository verification</title><h1>Kopia repository verification</h1><form method="post" action="/verify"><button>Verify repository</button></form><p><a href="/receipt">Read verification receipt</a></p>`)
	case r.Method == "GET" && r.RequestURI == "/receipt":
		c.mu.Lock()
		out := c.result
		c.mu.Unlock()
		if out.Status == "" {
			out.Status = "none"
		}
		writeResult(w, http.StatusOK, out)
	case r.Method == "POST" && r.RequestURI == "/verify":
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+authority || r.Header.Get("Sec-Fetch-Site") != "same-origin" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "Invalid verification request.", http.StatusForbidden)
			return
		}
		c.mu.Lock()
		if c.result.Status == "pending" || time.Since(c.last) < time.Minute {
			c.mu.Unlock()
			http.Error(w, "Verification already pending or just completed.", http.StatusConflict)
			return
		}
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			c.mu.Unlock()
			http.Error(w, "Verification unavailable.", 503)
			return
		}
		pending := receipt{Verification: hex.EncodeToString(id[:]), Status: "pending"}
		c.result = pending
		c.mu.Unlock()
		go func() {
			result := pending
			switch err := c.verify(result.Verification); {
			case err == nil:
				result.Status = "verified"
			case errors.Is(err, errDisarmed):
				result.Status = "disarmed"
			default:
				result.Status = "refused"
			}
			c.mu.Lock()
			c.result = result
			c.last = time.Now()
			c.mu.Unlock()
		}()
		writeResult(w, http.StatusAccepted, pending)
	default:
		http.NotFound(w, r)
	}
}

func writeResult(w http.ResponseWriter, status int, result receipt) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}

func verify(id string) error {
	fd, err := syscall.Open(custody, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return errDisarmed
	}
	f := os.NewFile(uintptr(fd), custody)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode != syscall.S_IFREG|0400 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size != 65 {
		return errDisarmed
	}
	password, err := io.ReadAll(io.LimitReader(f, 66))
	defer clear(password)
	if err != nil || !passwordPattern.Match(password) {
		return errDisarmed
	}
	_ = f.Close()
	cmd := exec.Command(task, "verify")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	cmd.Stdin = bytes.NewReader(password)
	// stdout/stderr go to /dev/null; never forward native details, paths or secrets.
	if err := cmd.Run(); err != nil {
		return err
	}
	// Root-only witness, never served directly. Commit it before returning success.
	tmp, err := os.CreateTemp("/run/p0-kopia-op", "verified-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.WriteString(tmp, id+"\n")
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), audit)
}

func main() {
	listener, err := net.Listen("unix", socket)
	if err != nil {
		os.Exit(1)
	}
	defer listener.Close()
	if os.Chown(socket, 0, 1000) != nil || os.Chmod(socket, 0660) != nil {
		os.Exit(1)
	}
	s := &http.Server{Handler: &console{verify: verify}, ReadHeaderTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	if s.Serve(listener) != nil {
		os.Exit(1)
	}
}
