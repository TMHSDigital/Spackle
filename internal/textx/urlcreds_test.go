package textx

import "testing"

func TestStripURLCreds(t *testing.T) {
	cases := map[string]string{
		"clone https://user:pw0451@host/x.git: failed":                    "clone https://host/x.git: failed",
		"https://TOKEN0451@host/x.git":                                    "https://host/x.git",
		"http://user:p@ss0451@host/x.git":                                 "http://host/x.git",
		"http://user:a/b0451@host/x.git":                                  "http://host/x.git",
		"https://u:p@ss/w@rd0451@host/r.git":                              "https://host/r.git",
		"x https://a:b@h/p and ssh://u@h2/r":                              "x https://h/p and ssh://h2/r",
		"https://gitlab.test/@group/repo.git":                             "https://gitlab.test/@group/repo.git",
		"https://github.com/org/repo@v2.git":                              "https://github.com/org/repo@v2.git",
		"https://staging.example.test/?next=a@b":                          "https://staging.example.test/?next=a@b",
		"https://registry.npmjs.org/@scope/pkg":                           "https://registry.npmjs.org/@scope/pkg",
		"http://host:8080/path@x/y":                                       "http://host:8080/path@x/y",
		"no url here, just user@example.test and a:b@c":                   "no url here, just user@example.test and a:b@c",
		"http://u:p'q0451@127.0.0.1/r.git":                                "http://127.0.0.1/r.git",
		`{"url":"https://api.example.test","contact":"ops@example.test"}`: `{"url":"https://api.example.test","contact":"ops@example.test"}`,
		`Post "https://u:pw0451@h.test/x": EOF`:                           `Post "https://h.test/x": EOF`,
		"http://u:pw0451@127.0.0.1:8080/repo@v2.git":                      "http://127.0.0.1:8080/repo@v2.git",
		"http://u:pw0451@localhost/@org/r.git":                            "http://localhost/@org/r.git",
		"https://u:pw0451@registry.npmjs.org/@scope/p":                    "https://registry.npmjs.org/@scope/p",
		"https://[::1]:8080/@org/r.git":                                   "https://[::1]:8080/@org/r.git",
		"https://u:pw0451@[::1]:8080/r.git":                               "https://[::1]:8080/r.git",
	}
	for in, want := range cases {
		if got := StripURLCreds(in); got != want {
			t.Errorf("StripURLCreds(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestURLHasPassword(t *testing.T) {
	for in, want := range map[string]bool{
		"https://user:pw@host/x.git":         true,
		"http://user:a/b@host/x.git":         true,
		"https://user@bitbucket.org/o/r.git": false,
		"https://host/@scope/repo.git":       false,
		"https://host/x.git":                 false,
		"https://host:8443/x.git":            false,
		"http://u:p'q@127.0.0.1/r.git":       true,
		"https://[::1]:8080/@org/r.git":      false,
	} {
		if got := URLHasPassword(in); got != want {
			t.Errorf("URLHasPassword(%q) = %v, want %v", in, got, want)
		}
	}
}
