//go:build windows

package windivert

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

const invalidHandleValue = ^uintptr(0)

// Windows error codes commonly returned when a WinDivert handle is shut down or closed.
const (
	errInvalidHandle    syscall.Errno = 6
	errBrokenPipe       syscall.Errno = 109
	errNoData           syscall.Errno = 232
	errOperationAborted syscall.Errno = 995
)

var (
	dllOnce sync.Once
	dll     *syscall.LazyDLL

	procOpen                *syscall.LazyProc
	procRecv                *syscall.LazyProc
	procSend                *syscall.LazyProc
	procHelperCalcChecksums *syscall.LazyProc
	procHelperCompileFilter *syscall.LazyProc
	procSetParam            *syscall.LazyProc
	procShutdown            *syscall.LazyProc
	procClose               *syscall.LazyProc
)

func initDLL() {
	dllOnce.Do(func() {
		dll = syscall.NewLazyDLL(resolveDLLPath())
		procOpen = dll.NewProc("WinDivertOpen")
		procRecv = dll.NewProc("WinDivertRecv")
		procSend = dll.NewProc("WinDivertSend")
		procHelperCalcChecksums = dll.NewProc("WinDivertHelperCalcChecksums")
		procHelperCompileFilter = dll.NewProc("WinDivertHelperCompileFilter")
		procSetParam = dll.NewProc("WinDivertSetParam")
		procShutdown = dll.NewProc("WinDivertShutdown")
		procClose = dll.NewProc("WinDivertClose")
	})
}

func resolveDLLPath() string {
	const dllName = "WinDivert.dll"

	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), dllName)
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate
		}
	}

	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for i := 0; i < 4; i++ {
			candidate := filepath.Join(dir, dllName)
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				return candidate
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	return dllName
}

// Handle wraps a native WinDivert handle with safe, idempotent Close semantics.
type Handle struct {
	mu     sync.Mutex
	raw    uintptr
	closed bool
}

// Open calls WinDivertOpen to open a packet capture/injection handle.
func Open(filter string, layer Layer, priority int16, flags Flag) (*Handle, error) {
	initDLL()
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("加载 WinDivert.dll 失败（请确认 WinDivert.dll 与 WinDivert64.sys 位于程序目录）: %w", err)
	}

	cFilter, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("过滤表达式包含非法空字符: %w", err)
	}

	r1, _, callErr := procOpen.Call(
		uintptr(unsafe.Pointer(cFilter)),
		uintptr(layer),
		uintptr(int64(priority)),
		uintptr(flags),
	)
	if r1 == 0 || r1 == invalidHandleValue {
		return nil, fmt.Errorf("WinDivertOpen(layer=%d, flags=0x%x) 失败: %w", layer, flags, callErr)
	}
	return &Handle{raw: r1}, nil
}

// Recv blocks until a packet matching the handle's filter is captured into buf.
func (h *Handle) Recv(buf []byte, addr *Address) (int, error) {
	if len(buf) == 0 {
		return 0, fmt.Errorf("WinDivertRecv: 接收缓冲区为空")
	}
	if addr == nil {
		return 0, fmt.Errorf("WinDivertRecv: addr 不能为空")
	}
	raw := h.rawHandle()
	if raw == 0 {
		return 0, errInvalidHandle
	}

	var recvLen uint32
	r1, _, callErr := procRecv.Call(
		raw,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	return int(recvLen), nil
}

// Send injects a raw IP packet using the given WinDivert address metadata.
func (h *Handle) Send(pkt []byte, addr *Address) (int, error) {
	if len(pkt) == 0 {
		return 0, fmt.Errorf("WinDivertSend: 数据包为空")
	}
	if addr == nil {
		return 0, fmt.Errorf("WinDivertSend: addr 不能为空")
	}
	raw := h.rawHandle()
	if raw == 0 {
		return 0, errInvalidHandle
	}

	var sendLen uint32
	r1, _, callErr := procSend.Call(
		raw,
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, callErr
	}
	return int(sendLen), nil
}

// SetParam configures WinDivert kernel queue parameters on the handle.
func (h *Handle) SetParam(param Param, value uint64) error {
	raw := h.rawHandle()
	if raw == 0 {
		return errInvalidHandle
	}
	r1, _, callErr := procSetParam.Call(raw, uintptr(param), uintptr(value))
	if r1 == 0 {
		return fmt.Errorf("WinDivertSetParam(param=%d, value=%d) 失败: %w", param, value, callErr)
	}
	return nil
}

// Shutdown signals the WinDivert handle to stop receiving and/or sending,
// immediately unblocking any goroutine blocked in Recv.
func (h *Handle) Shutdown(mode ShutdownMode) error {
	raw := h.rawHandle()
	if raw == 0 {
		return nil
	}
	r1, _, callErr := procShutdown.Call(raw, uintptr(mode))
	if r1 == 0 {
		return callErr
	}
	return nil
}

// Close shuts down and closes the WinDivert handle. Safe to call multiple times.
func (h *Handle) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	if h.closed || h.raw == 0 {
		h.mu.Unlock()
		return nil
	}
	raw := h.raw
	h.closed = true
	h.raw = 0
	h.mu.Unlock()

	// Unblock any active WinDivertRecv before closing the handle.
	_, _, _ = procShutdown.Call(raw, uintptr(ShutdownBoth))
	r1, _, callErr := procClose.Call(raw)
	if r1 == 0 {
		return fmt.Errorf("WinDivertClose 失败: %w", callErr)
	}
	return nil
}

func (h *Handle) rawHandle() uintptr {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0
	}
	return h.raw
}

// HelperCalcChecksums recalculates IP/TCP/UDP/ICMP checksums in-place via WinDivert.dll.
func HelperCalcChecksums(pkt []byte, addr *Address, flags ChecksumFlag) bool {
	if len(pkt) == 0 {
		return false
	}
	initDLL()
	if err := dll.Load(); err != nil {
		return false
	}

	var addrPtr uintptr
	if addr != nil {
		addrPtr = uintptr(unsafe.Pointer(addr))
	}
	r1, _, _ := procHelperCalcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		addrPtr,
		uintptr(flags),
	)
	return r1 != 0
}

// HelperCompileFilter validates a WinDivert filter string in user mode using WinDivert.dll.
// Does not require Administrator privileges or loading the kernel driver.
func HelperCompileFilter(filter string, layer Layer) error {
	initDLL()
	if err := dll.Load(); err != nil {
		return fmt.Errorf("加载 WinDivert.dll 失败: %w", err)
	}

	cFilter, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return fmt.Errorf("过滤表达式包含非法空字符: %w", err)
	}

	var errStrPtr *byte
	var errPos uint32
	r1, _, callErr := procHelperCompileFilter.Call(
		uintptr(unsafe.Pointer(cFilter)),
		uintptr(layer),
		0,
		0,
		uintptr(unsafe.Pointer(&errStrPtr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	if r1 != 0 {
		return nil
	}

	errMsg := cStringToGo(errStrPtr)
	if errMsg != "" {
		return fmt.Errorf("WinDivert 过滤语法错误 (pos=%d): %s", errPos, errMsg)
	}
	return fmt.Errorf("WinDivert 过滤编译失败 (pos=%d): %w", errPos, callErr)
}

// IsClosedError reports whether err indicates the handle was shut down or closed.
func IsClosedError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errNoData, errOperationAborted, errInvalidHandle, errBrokenPipe:
			return true
		}
	}
	return false
}

func cStringToGo(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	const maxLen = 512
	buf := make([]byte, 0, 64)
	for i := uintptr(0); i < maxLen; i++ {
		b := *(*byte)(unsafe.Add(unsafe.Pointer(ptr), i))
		if b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}
