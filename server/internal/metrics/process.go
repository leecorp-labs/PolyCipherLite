package metrics

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Process is what the operating system says about pclited: CPU time used,
// resident memory and open files (Linux; zero where unknown).
type Process struct {
	CPUSeconds float64 `json:"cpu_seconds"`
	RSSBytes   uint64  `json:"rss_bytes"`
	OpenFiles  int     `json:"open_files"`
}

// ReadProcess reads the CPU time of the process and, on Linux, its
// resident memory and open files from /proc.
func ReadProcess() Process {
	var p Process
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		p.CPUSeconds = tv(ru.Utime) + tv(ru.Stime)
	}
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			if pages, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				p.RSSBytes = pages * uint64(os.Getpagesize()) // #nosec G115 -- the page size is positive
			}
		}
	}
	if fds, err := os.ReadDir("/proc/self/fd"); err == nil {
		p.OpenFiles = len(fds)
	}
	return p
}

func tv(t syscall.Timeval) float64 { return float64(t.Sec) + float64(t.Usec)/1e6 }

// Disk is the space of the file system holding a folder.
type Disk struct {
	FreeBytes  uint64 `json:"free_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
}

// ReadDisk reads the free and total space where dir lives.
func ReadDisk(dir string) Disk {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return Disk{}
	}
	bs := uint64(st.Bsize) // #nosec G115 -- block size is positive
	return Disk{FreeBytes: st.Bavail * bs, TotalBytes: st.Blocks * bs}
}
