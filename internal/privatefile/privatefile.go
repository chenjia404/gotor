// Package privatefile 将敏感文件写入同目录下的私有临时文件，再发布完整内容。
package privatefile

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
)

// Create 只允许新建，目标已存在时绝不替换。用于首次初始化身份。
func Create(path string, data []byte) error {
	return write(path, data, os.Link)
}

// Replace 在内容完整写入后替换目标，用于显式保存和轮换。
func Replace(path string, data []byte) error {
	return write(path, data, os.Rename)
}

func write(path string, data []byte, publish func(string, string) error) error {
	tmp := filepath.Join(filepath.Dir(path), ".gotor-"+rand.Text())
	f, err := openExclusive(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := publish(tmp, path); err != nil {
		return fmt.Errorf("发布私有文件失败: %w", err)
	}
	return nil
}
