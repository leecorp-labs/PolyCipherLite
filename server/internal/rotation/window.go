package rotation

import "github.com/leecorp-labs/PolyCipherLite/server/internal/daywindow"

// Window is the time of day of the automatic re-encryption.
type Window = daywindow.Window

// ParseWindow reads "HH:MM-HH:MM"; empty means always open.
func ParseWindow(v string) (Window, error) { return daywindow.Parse(v) }
