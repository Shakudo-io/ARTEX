// artex-storage runs only on the trusted XFS storage host, outside task workloads.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/storagequota"
)

func run(ctx context.Context, args []string) error {
	return runWithExecutor(ctx, args, func(device string) (storagequota.Executor, error) { return storagequota.NewNative(device) })
}

func runWithExecutor(ctx context.Context, args []string, newExecutor func(string) (storagequota.Executor, error)) error {
	if len(args) == 1 && args[0] == "seccomp" {
		_, err := fmt.Fprintln(os.Stdout, storagequota.SeccompProfile())
		return err
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: artex-storage seccomp | artex-storage CONFIG init|status | artex-storage CONFIG serve SOCKET | artex-storage CONFIG serve-tls LISTENER_CONFIG | artex-storage CONFIG provision|retain|stage|cleanup TASK")
	}
	want := 3
	switch args[1] {
	case "init", "status":
		want = 2
	case "serve", "serve-tls", "provision", "retain", "stage", "cleanup":
	default:
		return fmt.Errorf("unknown storage command %q", args[1])
	}
	if len(args) != want {
		return fmt.Errorf("%s requires %d arguments after CONFIG", args[1], want-2)
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	var cfg storagequota.Config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err = dec.Decode(&cfg); err != nil {
		return err
	}
	native, err := newExecutor(cfg.Device)
	if err != nil {
		return err
	}
	a, err := storagequota.New(cfg, native)
	if err != nil {
		return err
	}
	task := ""
	if len(args) == 3 {
		task = args[2]
	}
	switch args[1] {
	case "init":
		return a.Init(ctx)
	case "status":
		v, e := a.Report(ctx)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	case "provision":
		v, e := a.Ensure(ctx, task)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	case "retain":
		return a.Retain(ctx, task, time.Now())
	case "stage":
		return a.Stage(ctx, task)
	case "cleanup":
		return a.Cleanup(ctx, task, time.Now())
	case "serve", "serve-tls":
		var ln net.Listener
		var e error
		if args[1] == "serve-tls" {
			ln, e = storagequota.ListenTLS(task)
		} else {
			if !filepath.IsAbs(task) || filepath.Clean(task) != task {
				return fmt.Errorf("serve requires an absolute Unix socket path in a protected directory")
			}
			if err := protectedSocket(task); err != nil {
				return err
			}
			// Never unlink an existing socket: another authority might still be serving.
			old := sysUmask()
			ln, e = net.Listen("unix", task)
			old()
		}
		if e != nil {
			return e
		}
		defer ln.Close()
		srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		done := make(chan struct{})
		defer close(done)
		go func() {
			select {
			case <-ctx.Done():
				_ = srv.Close()
			case <-done:
			}
		}()
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			return ctx.Err()
		}
		return err
	default:
		return fmt.Errorf("unknown storage command %q", args[1])
	}
}
func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
