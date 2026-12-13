package sse

import "mime"

// IsEventStreamContentType reports whether a Content-Type is SSE.
func IsEventStreamContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	return err == nil && mediaType == "text/event-stream"
}
