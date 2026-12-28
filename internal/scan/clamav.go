package scan

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Result décrit le résultat d'une analyse antivirus.
type Result struct {
	Skipped bool
	Clean   bool
	Threat  string
	Detail  string
}

// Scanner analyse un fichier via clamd (socket Unix).
type Scanner struct {
	enabled  bool
	required bool
	socket   string
	timeout  time.Duration
	maxSize  int64
}

// New construit un scanner ClamAV.
func New(enabled, required bool, socket string, timeout time.Duration, maxSize int64) *Scanner {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Scanner{
		enabled:  enabled,
		required: required,
		socket:   socket,
		timeout:  timeout,
		maxSize:  maxSize,
	}
}

// Enabled indique si l'analyse antivirus est activée dans la configuration.
func (s *Scanner) Enabled() bool {
	return s != nil && s.enabled
}

// Required indique si un ClamAV indisponible doit faire échouer l'analyse.
func (s *Scanner) Required() bool {
	return s != nil && s.required
}

// Available indique si le socket clamd est joignable.
func (s *Scanner) Available() bool {
	if s == nil || !s.enabled || s.socket == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", s.socket, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ScanFile analyse un fichier local. Si ClamAV est indisponible et non requis, l'analyse est ignorée.
func (s *Scanner) ScanFile(ctx context.Context, path string, size int64) (Result, error) {
	if s == nil || !s.enabled {
		return Result{Skipped: true, Clean: true, Detail: "antivirus désactivé"}, nil
	}
	if s.maxSize > 0 && size > s.maxSize {
		return Result{Skipped: true, Clean: true, Detail: "fichier trop volumineux pour l'analyse"}, nil
	}
	if !s.Available() {
		if s.required {
			return Result{}, fmt.Errorf("ClamAV indisponible (socket %s)", s.socket)
		}
		return Result{Skipped: true, Clean: true, Detail: "ClamAV indisponible, analyse ignorée"}, nil
	}

	deadline := time.Now().Add(s.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	conn, err := net.DialTimeout("unix", s.socket, s.timeout)
	if err != nil {
		if s.required {
			return Result{}, err
		}
		return Result{Skipped: true, Clean: true, Detail: err.Error()}, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	// Protocole clamd : commande INSTREAM.
	if _, err := io.WriteString(conn, "zINSTREAM\x00"); err != nil {
		return Result{}, err
	}

	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()

	buf := make([]byte, 32*1024)
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			var hdr [4]byte
			hdr[0] = byte(n >> 24)
			hdr[1] = byte(n >> 16)
			hdr[2] = byte(n >> 8)
			hdr[3] = byte(n)
			if _, err := conn.Write(hdr[:]); err != nil {
				return Result{}, err
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return Result{}, err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return Result{}, readErr
		}
	}
	// Chunk de taille 0 = fin de flux.
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return Result{}, err
	}

	line, err := bufio.NewReader(conn).ReadString(0)
	if err != nil && err != io.EOF {
		return Result{}, err
	}
	line = strings.TrimRight(line, "\x00\n\r")
	// Réponses typiques : "stream: OK" ou "stream: Eicar-Test-Signature FOUND"
	if strings.HasSuffix(line, "OK") {
		return Result{Clean: true, Detail: line}, nil
	}
	if strings.Contains(line, "FOUND") {
		threat := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "stream:"), "FOUND"))
		return Result{Clean: false, Threat: threat, Detail: line}, nil
	}
	return Result{}, fmt.Errorf("réponse ClamAV inattendue: %s", line)
}
