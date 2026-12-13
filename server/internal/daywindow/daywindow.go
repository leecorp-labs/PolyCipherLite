// Package daywindow reads a time-of-day window ("HH:MM-HH:MM") used by the
// automatic re-encryption (ARCHITECTURE D38).
package daywindow

import (
	"errors"
	"strings"
	"time"
)

// Window is a time of day, in the time zone of the server process, from
// Start to End (after midnight when End is before Start). The zero value is
// always open.
type Window struct {
	Start, End time.Duration // since midnight
	set        bool
}

var errWindow = errors.New("daywindow: window must be HH:MM-HH:MM, with different times")

// Parse reads "HH:MM-HH:MM"; empty means always open.
func Parse(v string) (Window, error) {
	if v == "" {
		return Window{}, nil
	}
	from, to, ok := strings.Cut(v, "-")
	a, err1 := time.Parse("15:04", from)
	b, err2 := time.Parse("15:04", to)
	if !ok || err1 != nil || err2 != nil || a.Equal(b) {
		return Window{}, errWindow
	}
	return Window{Start: sinceMidnight(a), End: sinceMidnight(b), set: true}, nil
}

func sinceMidnight(t time.Time) time.Duration {
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute +
		time.Duration(t.Second())*time.Second + time.Duration(t.Nanosecond())
}

// Until reports whether the window is open at now and when it closes (zero
// time = never).
func (w Window) Until(now time.Time) (end time.Time, open bool) {
	if !w.set {
		return time.Time{}, true
	}
	at := sinceMidnight(now)
	length := (w.End - w.Start + 24*time.Hour) % (24 * time.Hour)
	in := (at - w.Start + 24*time.Hour) % (24 * time.Hour)
	if in >= length {
		return time.Time{}, false
	}
	return now.Add(length - in), true
}
