package netx_test

import (
	"fmt"
	"log"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

func ExampleOrigins() {
	trusted := netx.ParseOrigins("https://example.com", "https://*.example.com", "myapp://")
	for _, url := range []string{"https://app.example.com/welcome", "myapp://callback", "https://example.com.evil.example", "javascript:alert(1)"} {
		fmt.Println(trusted.Trusts(url), url)
	}
	// Output:
	// true https://app.example.com/welcome
	// true myapp://callback
	// false https://example.com.evil.example
	// false javascript:alert(1)
}

func ExampleAppendQuery() {
	url, err := netx.AppendQuery("/welcome?from=mail#top", netx.Params("name", "Jo & Co"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(url)
	// Output: /welcome?from=mail&name=Jo+%26+Co#top
}
