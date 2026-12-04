//go:build !linux || (!amd64 && !arm64)

package storagequota

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("XFS allocator requires Linux amd64 or arm64")

type Native struct{}

func NewNative(string) (*Native, error)                       { return nil, errUnsupported }
func (*Native) Check(context.Context, Config) (Limit, error)  { return Limit{}, errUnsupported }
func (*Native) SetLimit(context.Context, uint32, Limit) error { return errUnsupported }
func (*Native) Usage(context.Context, uint32) (Usage, error)  { return Usage{}, errUnsupported }
func (*Native) Assign(context.Context, string, uint32) error  { return errUnsupported }
func (*Native) Project(context.Context, string) (uint32, bool, error) {
	return 0, false, errUnsupported
}
func inode(string) (uint64, error)      { return 0, errUnsupported }
func trustedDir(string, bool) error     { return errUnsupported }
func lockLedger(string) (func(), error) { return nil, errUnsupported }

func verifyMarker(string, string) error { return errUnsupported }
