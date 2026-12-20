package sbx

import "io"

// capWriter passes the first limit bytes to w and silently discards the
// rest, always reporting full writes so producers never stall or fail.
type capWriter struct {
	w             io.Writer
	left, dropped int64
}

func newCapWriter(w io.Writer, limit int64) *capWriter {
	return &capWriter{w: w, left: limit}
}

func (c *capWriter) Write(p []byte) (int, error) {
	n := min(int64(len(p)), c.left)
	c.left -= n
	c.dropped += int64(len(p)) - n
	if n == 0 {
		return len(p), nil
	}
	_, err := c.w.Write(p[:n])
	return len(p), err
}
