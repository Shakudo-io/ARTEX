//go:build linux && (amd64 || arm64)

package storagequota

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Linux UAPI: linux/fs.h and linux/dqblk_xfs.h. XFS quota block units are 512B.
const (
	fsGetXattr     = 0x801c581f
	fsSetXattr     = 0x401c5820
	projectInherit = 0x200
	xfsMagic       = 0x58465342
)

type fsxattr struct {
	Flags, Extsize, Nextents, Project, Cowextsize uint32
	Pad                                           [8]byte
}
type diskQuota struct {
	Version                                                    int8
	Flags                                                      int8
	Mask                                                       uint16
	ID                                                         uint32
	BlockHard, BlockSoft, InodeHard, InodeSoft, Blocks, Inodes uint64
	ITimer, BTimer                                             int32
	IWarn, BWarn                                               uint16
	TimerHigh                                                  [4]byte
	RTHard, RTSoft, RTCount                                    uint64
	RTTimer                                                    int32
	RTWarn                                                     uint16
	Pad                                                        int16
	Reserved                                                   [8]byte
}
type quotaStat struct {
	Version uint8
	Pad     uint8
	Flags   uint16
	Incore  uint32
	Rest    [152]byte
}

type Native struct{ device string }

func NewNative(device string) (*Native, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(device) {
		return nil, fmt.Errorf("%w: allocator requires storage-host root and an absolute block device", ErrUnavailable)
	}
	return &Native{device: device}, nil
}

func (n *Native) quotactl(cmd uintptr, id uint32, p unsafe.Pointer) error {
	dev, err := syscall.BytePtrFromString(n.device)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_QUOTACTL, (('X'<<8|cmd)<<8)|2, uintptr(unsafe.Pointer(dev)), uintptr(id), uintptr(p), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
func (n *Native) Check(ctx context.Context, cfg Config) (Limit, error) {
	if err := ctx.Err(); err != nil {
		return Limit{}, err
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(cfg.Root, &fs); err != nil {
		return Limit{}, err
	}
	if fs.Type != xfsMagic {
		return Limit{}, fmt.Errorf("%w: storage root is not XFS", ErrUnavailable)
	}
	var root, dev syscall.Stat_t
	if err := syscall.Stat(cfg.Root, &root); err != nil {
		return Limit{}, err
	}
	if err := syscall.Stat(n.device, &dev); err != nil {
		return Limit{}, err
	}
	if dev.Mode&syscall.S_IFMT != syscall.S_IFBLK || dev.Rdev != root.Dev || n.device != cfg.Device {
		return Limit{}, fmt.Errorf("%w: quota device does not back storage root", ErrUnavailable)
	}
	// Every ancestor is controlled by the storage administrator, not a writer.
	for p := cfg.Root; ; p = filepath.Dir(p) {
		if err := trustedDir(p, false); err != nil {
			return Limit{}, err
		}
		if p == "/" {
			break
		}
	}
	s := quotaStat{Version: 1}
	if err := n.quotactl(8, 0, unsafe.Pointer(&s)); err != nil {
		return Limit{}, fmt.Errorf("XFS quota status: %w", err)
	}
	if s.Version != 1 || s.Flags&0x30 != 0x30 {
		return Limit{}, fmt.Errorf("%w: XFS project accounting and enforcement required", ErrUnavailable)
	}
	return Limit{uint64(fs.Bavail) * uint64(fs.Bsize), fs.Ffree}, nil
}
func (n *Native) SetLimit(ctx context.Context, id uint32, l Limit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q := diskQuota{Version: 1, Flags: 2, Mask: 0xf, ID: id, BlockHard: l.Bytes / 512, InodeHard: l.Inodes}
	return n.quotactl(4, id, unsafe.Pointer(&q))
}
func (n *Native) Usage(ctx context.Context, id uint32) (Usage, error) {
	if err := ctx.Err(); err != nil {
		return Usage{}, err
	}
	q := diskQuota{Version: 1, Flags: 2, ID: id}
	err := n.quotactl(3, id, unsafe.Pointer(&q))
	// An unallocated ID may have no dquot yet.
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH) {
		return Usage{}, nil
	}
	if err != nil {
		return Usage{}, err
	}
	if q.Version != 1 || q.Flags != 2 || q.ID != id || q.RTHard != 0 || q.RTCount != 0 {
		return Usage{}, errors.New("unsupported XFS quota response/realtime data")
	}
	return Usage{Limit: Limit{q.BlockHard * 512, q.InodeHard}, Used: Limit{q.Blocks * 512, q.Inodes}}, nil
}
func xattr(path string, set bool, id uint32) (fsxattr, error) {
	var x fsxattr
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return x, err
	}
	defer syscall.Close(fd)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), fsGetXattr, uintptr(unsafe.Pointer(&x)))
	if errno != 0 {
		return x, errno
	}
	if set {
		if x.Project != 0 && x.Project != id {
			return x, errors.New("refusing to reassign an existing project")
		}
		x.Project = id
		x.Flags |= projectInherit
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), fsSetXattr, uintptr(unsafe.Pointer(&x)))
		if errno != 0 {
			return x, errno
		}
		if err = syscall.Fsync(fd); err != nil {
			return x, err
		}
	}
	return x, nil
}
func (n *Native) Assign(ctx context.Context, p string, id uint32) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := xattr(p, true, id)
	return err
}
func (n *Native) Project(ctx context.Context, p string) (uint32, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	x, err := xattr(p, false, 0)
	return x.Project, x.Flags&projectInherit != 0, err
}

func inode(p string) (uint64, error) {
	var s syscall.Stat_t
	err := syscall.Lstat(p, &s)
	if err == nil && s.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		err = errors.New("not a directory")
	}
	return s.Ino, err
}
func trustedDir(p string, private bool) error {
	if err := cleanPath("/", p); err != nil {
		return err
	}
	var s syscall.Stat_t
	if err := syscall.Lstat(p, &s); err != nil {
		return err
	}
	if s.Mode&syscall.S_IFMT != syscall.S_IFDIR || int(s.Uid) != os.Geteuid() || s.Mode&0022 != 0 || private && s.Mode&0077 != 0 {
		return fmt.Errorf("%w: untrusted directory %s", ErrUnavailable, p)
	}
	return nil
}
func lockLedger(p string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(p, "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}

// A worker may unlink its marker. Never follow its replacement or block on a
// FIFO/device while privileged, even when the bytes would match the identity.
func verifyMarker(dir, identity string) error {
	fd, err := syscall.Open(filepath.Join(dir, Marker), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: marker: %v", ErrUnavailable, err)
	}
	f := os.NewFile(uintptr(fd), Marker)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0444 {
		return fmt.Errorf("%w: marker must be a regular 0444 file", ErrUnavailable)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 100))
	if err != nil || string(raw) != identity {
		return fmt.Errorf("%w: allocation marker mismatch", ErrUnavailable)
	}
	return nil
}
