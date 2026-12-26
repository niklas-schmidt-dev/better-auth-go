package cimd

// SetConnect replaces how connections are made, after an address was chosen.
func (t *Transport) SetConnect(connect dialFunc) { t.connect = connect }
