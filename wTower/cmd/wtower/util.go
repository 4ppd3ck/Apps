package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func pyBool(v any) string {
	if b, ok := v.(bool); ok && b {
		return "True"
	}
	if b, ok := v.(bool); ok && !b {
		return "False"
	}
	return fmt.Sprintf("%v", v)
}

// browserCmd builds (but does not start) the command that opens url,
// mirroring webbrowser.open() for the supported platforms.
func browserCmd(url string) *exec.Cmd {
	if browser := os.Getenv("BROWSER"); browser != "" {
		parts := strings.Fields(browser)
		return exec.Command(parts[0], append(parts[1:], url)...)
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		return exec.Command("open", url)
	default:
		return exec.Command("xdg-open", url)
	}
}

// openBrowser mirrors webbrowser.open() for the supported platforms.
func openBrowser(url string) {
	_ = browserCmd(url).Start()
}
