package privatefile

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 从创建开始禁用权限继承，仅为当前进程的用户授予访问权。
func userDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
}

func openExclusive(path string) (*os.File, error) {
	sd, err := userDescriptor()
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.READ_CONTROL, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), path)
	// 文件系统不支持访问控制列表时，在写入任何敏感内容前停止。
	if err := checkHandle(h, sd); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

func checkHandle(h windows.Handle, want *windows.SECURITY_DESCRIPTOR) error {
	got, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if expected := want.String(); expected == "" || got.String() != expected {
		return fmt.Errorf("文件访问控制列表未限制为当前用户")
	}
	return nil
}

// Check 校验实际 DACL，Windows 的 FileMode 无法表达用户访问权限。
func Check(path string) error {
	sd, err := userDescriptor()
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return checkHandle(windows.Handle(f.Fd()), sd)
}
