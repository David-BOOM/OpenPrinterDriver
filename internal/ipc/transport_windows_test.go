//go:build windows

package ipc

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsNamedPipeProtectedDACL(t *testing.T) {
	addr := testIPCAddr(t)
	ln, err := listenIPC(addr)
	if err != nil {
		t.Fatalf("listenIPC(%s): %v", addr, err)
	}
	defer ln.Close()

	pl, ok := ln.(*pipeListener)
	if !ok {
		t.Fatalf("expected *pipeListener, got %T", ln)
	}

	// Verify SE_DACL_PROTECTED is set on the pipe's actual kernel handle.
	sd, err := windows.GetSecurityInfo(
		pl.nextPipe,
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetSecurityInfo on Named Pipe handle: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("Named Pipe DACL is NOT protected (SE_DACL_PROTECTED missing): control=0x%x", ctrl)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		t.Fatalf("unexpected pipe DACL: dacl=%v defaulted=%v err=%v", dacl, defaulted, err)
	}
	sddl := sd.String()
	for _, forbidden := range []string{";WD)", ";BU)", ";AU)", ";NU)", ";OW)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("Named Pipe SDDL contains forbidden broad principal %s: %s", forbidden, sddl)
		}
	}

	// Verify pipe squatting protection: a second listener on the same pipe name MUST fail.
	if ln2, err := listenIPC(addr); err == nil {
		_ = ln2.Close()
		t.Fatalf("second listenIPC on %s succeeded; expected FILE_FLAG_FIRST_PIPE_INSTANCE rejection", addr)
	}

	// Verify DefaultAddr produces the expected user-SID-hashed local pipe path.
	def, err := DefaultAddr("")
	if err != nil {
		t.Fatalf("DefaultAddr: %v", err)
	}
	if err := ValidateAddr(def); err != nil {
		t.Fatalf("DefaultAddr %q failed ValidateAddr: %v", def, err)
	}
}
