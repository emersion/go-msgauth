package authres

import (
	"testing"
)

func TestFormat(t *testing.T) {
	for _, test := range msgauthTests {
		v := Format(test.identifier, test.results)
		if v != test.value {
			t.Errorf("Expected formatted header field to be \n%q\n but got \n%q", test.value, v)
		}
	}
}

func TestFormat_quotedPair(t *testing.T) {
	tests := []struct {
		helo string
		want string
	}{
		{`a"b`, `example.com; spf=none smtp.helo="a\"b"`},
		{`a\";b=c`, `example.com; spf=none smtp.helo="a\\\";b=c"`},
		{`h(\`, `example.com; spf=none smtp.helo="h(\\"`},
	}
	for _, test := range tests {
		v := Format("example.com", []Result{&SPFResult{Value: ResultNone, Helo: test.helo}})
		if v != test.want {
			t.Errorf("Format(Helo: %q) = \n%q\n want \n%q", test.helo, v, test.want)
		}
	}
}
