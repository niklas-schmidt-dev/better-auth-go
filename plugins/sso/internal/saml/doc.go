// Package saml is the part of SAML 2.0 that a service provider needs for the Web
// Browser SSO and Single Logout profiles: metadata, requests, and above all
// deciding whether a message can be believed.
//
// The rule that everything else follows from: values are only read from bytes
// that a signature was verified over. [ServiceProvider.ParseResponse] verifies
// the signature, takes the canonical form it covers, parses that again and
// forgets the document it came from.
package saml
