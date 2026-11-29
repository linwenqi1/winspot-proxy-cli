//go:build windows

package config

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// CheckAdmin verifies that the current process runs with Windows Administrator privileges.
func CheckAdmin() error {
	isAdmin, err := IsAdmin()
	if err != nil {
		return fmt.Errorf("检查 Windows 管理员权限失败: %w", err)
	}
	if !isAdmin {
		return fmt.Errorf("权限不足：请以管理员身份运行本程序（WinDivert 驱动需要管理员权限）")
	}
	return nil
}

// IsAdmin returns true if the current process token is a member of the local Administrators group.
func IsAdmin() (bool, error) {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false, err
	}
	defer windows.FreeSid(sid)

	token := windows.Token(0)
	return token.IsMember(sid)
}
