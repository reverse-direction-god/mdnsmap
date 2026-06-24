package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"mdnsmap/internal/asset"
)

func Write(w io.Writer, result asset.Result, format string) error {
	switch strings.ToLower(format) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	case "text", "":
		return writeText(w, result)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeText(w io.Writer, result asset.Result) error {
	if _, err := fmt.Fprintln(w, "services:"); err != nil {
		return err
	}
	for _, svc := range result.Services {
		header := svc.Service + ":"
		if svc.Port > 0 {
			header = fmt.Sprintf("%d/%s %s:", svc.Port, svc.Protocol, svc.Service)
		}
		if _, err := fmt.Fprintln(w, header); err != nil {
			return err
		}
		if svc.Banner != "" {
			if _, err := fmt.Fprintln(w, svc.Banner); err != nil {
				return err
			}
		}
	}

	if _, err := fmt.Fprintln(w, "answers:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "PTR:"); err != nil {
		return err
	}
	for _, ptr := range result.Answers.PTR {
		if _, err := fmt.Fprintln(w, ptr); err != nil {
			return err
		}
	}
	return nil
}
