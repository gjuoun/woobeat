package main

import (
	"fmt"
	"io"
	"runtime"
)

var (
	buildVersion = "dev"
	buildCommit  = "unknown"
	buildDate    = "unknown"
)

func versionString() string {
	return fmt.Sprintf(
		"version: %s\ncommit: %s\nbuilt: %s\ngo: %s\nos/arch: %s/%s\n",
		buildVersion,
		buildCommit,
		buildDate,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
	)
}

func writeVersion(w io.Writer) {
	fmt.Fprint(w, versionString())
}
