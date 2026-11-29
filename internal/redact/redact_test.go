package redact

import "testing"

func TestLine(t *testing.T) {
	cases := map[string]string{
		`GET /x?email=a@b.it from 203.0.113.7:443`:                   `GET /x?[Q] from [IP]`,
		`Authorization: Bearer abcdef`:                               `Authorization: [SECRET]`,
		`user mario.rossi@example.com logged in`:                     `user [EMAIL] logged in`,
		`call +39 333 1234567 now`:                                   `call [NUM] now`,
		`token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk`: `token=[SECRET]`,
		`fe80::1 connected`:                                          `[IP6] connected`,
	}
	for in, want := range cases {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	if len(Line(string(make([]byte, 400)))) != 300 {
		t.Error("lines must be cut to 300 bytes")
	}
}
