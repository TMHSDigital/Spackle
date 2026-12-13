package config

import "testing"

func TestValidateCrawlBrowser(t *testing.T) {
	for _, ok := range []string{"auto", "off", "/usr/bin/chromium"} {
		c := Default()
		c.Crawl.Browser = ok
		if err := c.Validate(); err != nil {
			t.Errorf("browser %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "chrome", "on"} {
		c := Default()
		c.Crawl.Browser = bad
		if err := c.Validate(); err == nil {
			t.Errorf("browser %q was accepted", bad)
		}
	}
	if Default().Crawl.Browser != "auto" {
		t.Error("the browser crawler must default to auto")
	}
}
