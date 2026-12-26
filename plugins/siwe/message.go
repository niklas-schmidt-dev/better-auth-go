package siwe

import (
	"encoding/hex"
	"math"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/sha3"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// message holds the members of an ERC-4361 message that the plugin checks.
// Members that are missing or malformed are empty.
type message struct {
	domain, address, nonce    string
	chainID                   int64
	expirationTime, notBefore string
}

var (
	headerPattern  = regexp.MustCompile(`^(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?(\S+) wants you to sign in with your Ethereum account:$`)
	addressPattern = regexp.MustCompile(`^0x[a-fA-F0-9]{40}$`)
	fieldPattern   = regexp.MustCompile(`^([A-Za-z ]+): ([^\r\x{2028}\x{2029}]*)$`)
	schemePattern  = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
)

// parseMessage reads what the wallet has signed. The fields follow the free text
// of the statement, so of two with one name the last counts.
func parseMessage(text string) message {
	var m message
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if found := headerPattern.FindStringSubmatch(lines[0]); found != nil {
		m.domain = found[1]
	}
	if len(lines) > 1 {
		if address := js.TrimSpace(lines[1]); addressPattern.MatchString(address) {
			m.address = ChecksumAddress(address)
		}
	}
	for _, line := range lines {
		field := fieldPattern.FindStringSubmatch(line)
		if field == nil {
			continue
		}
		switch value := field[2]; field[1] {
		case "Chain ID":
			if id := js.ParseNumber(value); id == math.Trunc(id) && id > 0 && id <= 1<<53 {
				m.chainID = int64(id)
			} else if id == math.Trunc(id) {
				m.chainID = 0
			}
		case "Nonce":
			m.nonce = value
		case "Expiration Time":
			m.expirationTime = value
		case "Not Before":
			m.notBefore = value
		}
	}
	return m
}

// normalizeDomain reduces a domain or URL to its host and port.
func normalizeDomain(domain string) string {
	domain = js.ToLower(js.TrimSpace(domain))
	domain = domain[len(schemePattern.FindString(domain)):]
	host, _, _ := strings.Cut(domain, "/")
	return host
}

func parseTime(text string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, text); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ChecksumAddress returns an Ethereum address with the capital letters that
// ERC-55 defines as its checksum. The address is 0x and 40 hexadecimal digits.
func ChecksumAddress(address string) string {
	digits := []byte(strings.TrimPrefix(strings.ToLower(address), "0x"))
	h := sha3.NewLegacyKeccak256()
	h.Write(digits)
	sum := hex.EncodeToString(h.Sum(nil))
	for i, c := range digits {
		if c >= 'a' && i < len(sum) && sum[i] >= '8' {
			digits[i] = c - 'a' + 'A'
		}
	}
	return "0x" + string(digits)
}
