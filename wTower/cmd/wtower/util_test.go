package main

import (
	"runtime"
	"testing"
)

func TestPyBool(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{true, "True"},
		{false, "False"},
		{nil, "<nil>"},
		{1, "1"},
		{"root", "root"},
		{1.5, "1.5"},
	}
	for _, c := range cases {
		if got := pyBool(c.in); got != c.want {
			t.Errorf("pyBool(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestBrowserCmd(t *testing.T) {
	t.Setenv("BROWSER", "firefox -headless")
	cmd := browserCmd("http://127.0.0.1:8765/")
	if cmd.Args[0] != "firefox" || len(cmd.Args) != 3 || cmd.Args[1] != "-headless" {
		t.Fatalf("BROWSER override not honored: %+v", cmd.Args)
	}

	t.Setenv("BROWSER", "")
	cmd = browserCmd("http://127.0.0.1:8765/")
	switch runtime.GOOS {
	case "darwin":
		if cmd.Args[0] != "open" {
			t.Errorf("darwin default browser = %q, want open", cmd.Args[0])
		}
	case "windows":
		if cmd.Args[0] != "rundll32" {
			t.Errorf("windows default browser = %q, want rundll32", cmd.Args[0])
		}
	default:
		if cmd.Args[0] != "xdg-open" {
			t.Errorf("linux default browser = %q, want xdg-open", cmd.Args[0])
		}
	}
	if cmd.Args[len(cmd.Args)-1] != "http://127.0.0.1:8765/" {
		t.Errorf("url not passed as last arg: %+v", cmd.Args)
	}
}
