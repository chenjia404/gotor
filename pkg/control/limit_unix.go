//go:build unix

package control

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// 返回进程当前的软限制，读取失败时按控制协议报告未知。
func descriptorLimit() string {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return "-1"
	}
	return strconv.FormatUint(uint64(limit.Cur), 10)
}
