//go:build !windows

package privatefile

import (
	"fmt"
	"os"
)

func openExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// Check 检查普通文件的权限是否仅允许所有者读写。
func Check(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("需要权限为 0600 的普通文件，实际为 %s", info.Mode())
	}
	return nil
}
