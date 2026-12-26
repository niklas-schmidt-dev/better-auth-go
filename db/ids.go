package db

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"uuid"
)

// IDGenerator is an optional capability of a [Driver] whose backend wants its
// own kind of random id, such as an ObjectId. It replaces [RandomIDs] only.
type IDGenerator interface {
	// NewID returns an id for a new row of the table.
	NewID(t *Table) string
	// DeterministicID turns a digest of at least 16 bytes into an id the
	// table's id column accepts.
	DeterministicID(t *Table, digest []byte) string
}

const idAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// randomID returns 32 uniformly random letters and digits.
func randomID() string {
	const accept = 256 - 256%len(idAlphabet)
	var (
		id  [32]byte
		buf [48]byte
	)
	for n := 0; n < len(id); {
		rand.Read(buf[:])
		for _, b := range buf {
			if int(b) < accept && n < len(id) {
				id[n] = idAlphabet[int(b)%len(idAlphabet)]
				n++
			}
		}
	}
	return string(id[:])
}

// newID returns the id of a new row, or false when the database supplies it.
func (c *Conn) newID(t *Table) (string, bool) {
	switch c.ids.mode {
	case idUUID:
		return uuid.NewV4().String(), true
	case idCustom:
		id := c.ids.generate(t.Key)
		return id, id != ""
	case idRandom:
		if g, ok := c.driver.(IDGenerator); ok {
			return g.NewID(t), true
		}
		return randomID(), true
	}
	return "", false
}

// NewID returns an id like that of a new T, for a response that must look as if
// a row had been created. If the database assigns ids it is a random string.
func (c *Conn) NewID[T Model]() (string, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return "", err
	}
	id, ok := c.newID(m.table)
	if !ok {
		id = randomID()
	}
	return id, nil
}

// keepID returns the id to store for a row that brings its own, following the
// strategy: one that does not fit is replaced.
func (c *Conn) keepID(t *Table, id string) (string, bool) {
	switch {
	case id == "":
		return c.newID(t)
	case c.ids.Serial():
		_, err := strconv.ParseInt(id, 10, 64)
		return id, err == nil
	case c.ids.UUID() && !isUUID(id):
		return c.newID(t)
	}
	return id, true
}

// isUUID accepts the canonical form with versions 1 to 5, like upstream.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	if _, err := uuid.Parse(s); err != nil {
		return false
	}
	switch s[19] {
	case '8', '9', 'a', 'b', 'A', 'B':
		return s[14] >= '1' && s[14] <= '5'
	}
	return false
}

// DeterministicID derives a primary key for T from the digest of a value, so
// that a second [Conn.InsertWithID] for the same value fails with [ErrUnique].
// Single-use records (assertion ids, DPoP proofs) are guarded that way. The
// digest must have at least 16 bytes.
//
// With [SerialIDs] the database replaces the id, and nothing is guarded. The
// Conn logs a warning once.
func (c *Conn) DeterministicID[T Model](digest []byte) (string, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return "", err
	}
	if c.ids.UUID() {
		b := uuid.UUID(digest[:16])
		b[6] = b[6]&0x0f | 0x50
		b[8] = b[8]&0x3f | 0x80
		return b.String(), nil
	}
	if c.ids.Serial() {
		c.warnSerial.Do(func() {
			c.log.Warn("single-use checks (such as SAML assertion ids, DPoP proofs and private_key_jwt assertions) need string ids and are not enforced with db.SerialIDs")
		})
	} else if g, ok := c.driver.(IDGenerator); ok {
		return g.DeterministicID(m.table, digest), nil
	}
	if name := c.driver.Name(); (name == "mysql" || name == "mssql") && len(digest) > 24 {
		digest = digest[:24] // id columns are varchar(36) there
	}
	return base64.RawURLEncoding.EncodeToString(digest), nil
}

// ObjectIDFromDigest is the DeterministicID of backends with 12-byte ObjectIds.
func ObjectIDFromDigest(digest []byte) string { return hex.EncodeToString(digest[:12]) }
