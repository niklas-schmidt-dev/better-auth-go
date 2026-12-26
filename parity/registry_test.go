package parity_test

import betterauth "github.com/niklas-schmidt-dev/better-auth-go"

// setup builds the plugins of one configuration in the manifest.
type setup struct {
	// requires are plugins the tested one cannot start without. What they add
	// is not compared.
	requires func() []betterauth.Plugin
	// configurations have the names and the meaning of those in
	// upstream/extract/src/plugins.ts. "default" is the plugin with nothing but
	// its mandatory options.
	configurations map[string]func() betterauth.Plugin
}

// plugins holds the Go counterpart of every plugin in the manifest, by its
// name there. A new plugin adds one entry:
//
//	"two-factor": {configurations: map[string]func() betterauth.Plugin{
//		"default": func() betterauth.Plugin { return twofactor.New(twofactor.Config{}) },
//		"otp":     func() betterauth.Plugin { return twofactor.New(twofactor.Config{SendOTP: ...}) },
//	}},
//
// Then remove its line from pending.json and run
//
//	go test ./parity -run TestManifest/two-factor
var plugins = map[string]setup{}
