//go:build linux

// OwnMesh overlay-client fixed initial launcher.
//
// Docker non-root containers do not receive effective/ambient capabilities from
// `cap_add` under `no-new-privileges`, while tailscaled needs CAP_NET_ADMIN for its
// TUN device, routes and netfilter integration. This static, fixed-purpose launcher
// starts as the container's initial UID 0, validates the exact minimal capability
// setup, immediately clears supplementary groups, irreversibly drops to 20003:20003,
// leaves only CAP_NET_ADMIN effective/permitted/inheritable/ambient, verifies the
// result, and execs the fixed entrypoint with no arguments.
//
// It deliberately accepts no command-line input, reads no files or secrets, does not
// fork/execute arbitrary programs, and contains no variable target runtime path.
// The same source is compiled a second time with -X main.purpose=health; in that
// fixed build it drops to 20003:20003 with zero effective/permitted/inheritable/
// ambient capabilities and execs the fixed read-only health probe.
package main

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	targetUID = 20003
	targetGID = 20003
)

// fixedEntrypoint is not derived from argv, environment, or any runtime file.
const fixedEntrypoint = "/usr/local/bin/ownmesh-overlay-entrypoint"

// fixedHealthcheck is the second compiled launcher's fixed target.
const fixedHealthcheck = "/usr/local/bin/ownmesh-overlay-healthcheck"

// purpose is selected only at link time (`-X main.purpose=health`), never from
// argv, environment, files, or any other external input.
var purpose = "entrypoint"

const (
	capSetGID   = 6
	capSetUID   = 7
	capNetAdmin = 12
	capScanMax  = 63
)

const (
	prSetKeepCaps        = 8
	prCapBsetRead        = 23
	prGetNoNewPrivs      = 39
	prCapAmbient         = 47
	prCapAmbientISSet    = 1
	prCapAmbientRaise    = 2
	prCapAmbientClearAll = 4
	linuxCapabilityV3    = 0x20080522
)

type capUserHeader struct {
	Version uint32
	PID     int32
}

type capUserData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

func fail(message string) {
	_, _ = syscall.Write(2, []byte("ownmesh-overlay-launcher: "+message+"\n"))
	os.Exit(126)
}

func allowedCaps() uint64 {
	return (uint64(1) << capSetGID) | (uint64(1) << capSetUID) | (uint64(1) << capNetAdmin)
}

func capMask(data [2]capUserData, get func(capUserData) uint32) uint64 {
	return uint64(get(data[0])) | uint64(get(data[1]))<<32
}

func readCaps() ([2]capUserData, error) {
	header := capUserHeader{Version: linuxCapabilityV3, PID: 0}
	var data [2]capUserData
	_, _, errno := syscall.Syscall(
		syscall.SYS_CAPGET,
		uintptr(unsafe.Pointer(&header)),
		uintptr(unsafe.Pointer(&data)),
		0,
	)
	if errno != 0 {
		return data, errno
	}
	return data, nil
}

func setCapsAllThreads(effective, permitted, inheritable uint32) error {
	header := capUserHeader{Version: linuxCapabilityV3, PID: 0}
	data := [2]capUserData{
		{Effective: effective, Permitted: permitted, Inheritable: inheritable},
		{},
	}
	_, _, errno := syscall.AllThreadsSyscall(
		syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&header)),
		uintptr(unsafe.Pointer(&data)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func prctlAllThreads(option, a2, a3, a4, a5 uintptr) (uintptr, error) {
	value, _, errno := syscall.AllThreadsSyscall6(
		syscall.SYS_PRCTL,
		option,
		a2,
		a3,
		a4,
		a5,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return value, nil
}

func readBoundingCaps() (uint64, error) {
	var mask uint64
	for capNumber := 0; capNumber <= capScanMax; capNumber++ {
		value, _, errno := syscall.Syscall6(
			syscall.SYS_PRCTL,
			prCapBsetRead,
			uintptr(capNumber),
			0,
			0,
			0,
			0,
		)
		if errno == syscall.EINVAL {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		if value == 1 {
			mask |= uint64(1) << uint(capNumber)
		}
	}
	return mask, nil
}

func checkAmbientCaps(expected uint64) error {
	for capNumber := 0; capNumber <= capScanMax; capNumber++ {
		value, err := prctlAllThreads(prCapAmbient, prCapAmbientISSet, uintptr(capNumber), 0, 0)
		if err != nil {
			if err == syscall.EINVAL {
				continue
			}
			return err
		}
		if value != 0 {
			if expected&(uint64(1)<<uint(capNumber)) == 0 {
				return syscall.EPERM
			}
			if capNumber == capNetAdmin {
				continue
			}
			return syscall.EPERM
		}
	}
	if expected != 0 {
		value, err := prctlAllThreads(prCapAmbient, prCapAmbientISSet, capNetAdmin, 0, 0)
		if err != nil || value != 1 {
			return syscall.EPERM
		}
	}
	return nil
}

func verifyIdsAndNoNewPrivs() error {
	ruid, euid, suid, err := getresuid()
	if err != nil || ruid != targetUID || euid != targetUID || suid != targetUID {
		return syscall.EPERM
	}
	rgid, egid, sgid, err := getresgid()
	if err != nil || rgid != targetGID || egid != targetGID || sgid != targetGID {
		return syscall.EPERM
	}
	if syscall.Getuid() != targetUID || syscall.Geteuid() != targetUID ||
		syscall.Getgid() != targetGID || syscall.Getegid() != targetGID {
		return syscall.EPERM
	}
	groups, err := syscall.Getgroups()
	if err != nil || len(groups) != 0 {
		return syscall.EPERM
	}
	nnp, err := prctlAllThreads(prGetNoNewPrivs, 0, 0, 0, 0)
	if err != nil || nnp != 1 {
		return syscall.EPERM
	}
	return nil
}

func getresuid() (int, int, int, error) {
	var ruid, euid, suid uint32
	_, _, errno := syscall.Syscall(
		syscall.SYS_GETRESUID,
		uintptr(unsafe.Pointer(&ruid)),
		uintptr(unsafe.Pointer(&euid)),
		uintptr(unsafe.Pointer(&suid)),
	)
	if errno != 0 {
		return -1, -1, -1, errno
	}
	return int(ruid), int(euid), int(suid), nil
}

func getresgid() (int, int, int, error) {
	var rgid, egid, sgid uint32
	_, _, errno := syscall.Syscall(
		syscall.SYS_GETRESGID,
		uintptr(unsafe.Pointer(&rgid)),
		uintptr(unsafe.Pointer(&egid)),
		uintptr(unsafe.Pointer(&sgid)),
	)
	if errno != 0 {
		return -1, -1, -1, errno
	}
	return int(rgid), int(egid), int(sgid), nil
}

func validateInitial(requireNetAdmin bool) uint64 {
	// Fixed validation of the initial state granted by Compose.
	if syscall.Getuid() != 0 || syscall.Geteuid() != 0 || syscall.Getgid() != 0 || syscall.Getegid() != 0 {
		fail("expected initial uid/gid 0:0")
	}
	ruid, euid, suid, err := getresuid()
	if err != nil || ruid != 0 || euid != 0 || suid != 0 {
		fail("unexpected initial saved uid")
	}
	rgid, egid, sgid, err := getresgid()
	if err != nil || rgid != 0 || egid != 0 || sgid != 0 {
		fail("unexpected initial saved gid")
	}
	nnpValue, err := prctlAllThreads(prGetNoNewPrivs, 0, 0, 0, 0)
	if err != nil || nnpValue != 1 {
		fail("no-new-privileges must be enabled")
	}
	initial, err := readCaps()
	if err != nil {
		fail("cannot read initial capabilities")
	}
	effective := capMask(initial, func(d capUserData) uint32 { return d.Effective })
	permitted := capMask(initial, func(d capUserData) uint32 { return d.Permitted })
	inheritable := capMask(initial, func(d capUserData) uint32 { return d.Inheritable })
	expected := allowedCaps()
	required := (uint64(1) << capSetGID) | (uint64(1) << capSetUID)
	if effective&^expected != 0 || permitted&^expected != 0 || inheritable&^expected != 0 ||
		effective&required != required || permitted&required != required {
		fail("unexpected initial capability set")
	}
	if requireNetAdmin && (effective != expected || permitted != expected) {
		fail("unexpected initial capability set")
	}
	bounding, err := readBoundingCaps()
	if err != nil || bounding&^expected != 0 || bounding&required != required ||
		(requireNetAdmin && bounding != expected) {
		fail("unexpected initial bounding set")
	}
	if err := checkAmbientCaps(0); err != nil {
		fail("unexpected initial ambient capabilities")
	}
	return expected
}

func runEntrypoint() {
	expected := validateInitial(true)
	// Clear supplementary groups and irreversibly drop all IDs to 20003:20003.
	if err := syscall.Setgroups([]int{}); err != nil {
		fail("cannot clear supplementary groups")
	}
	if _, err := prctlAllThreads(prSetKeepCaps, 1, 0, 0, 0); err != nil {
		fail("cannot set keepcaps for uid transition")
	}
	if err := syscall.Setresgid(targetGID, targetGID, targetGID); err != nil {
		fail("cannot drop gid")
	}
	if err := syscall.Setresuid(targetUID, targetUID, targetUID); err != nil {
		fail("cannot drop uid")
	}
	// Preserve only CAP_NET_ADMIN; SETUID/SETGID are no longer permitted or effective.
	netAdmin := uint32(1) << capNetAdmin
	if err := setCapsAllThreads(netAdmin, netAdmin, netAdmin); err != nil {
		fail("cannot reduce capabilities after uid drop")
	}
	if _, err := prctlAllThreads(prSetKeepCaps, 0, 0, 0, 0); err != nil {
		fail("cannot clear keepcaps flag")
	}
	if _, err := prctlAllThreads(prCapAmbient, prCapAmbientClearAll, 0, 0, 0); err != nil {
		fail("cannot clear ambient set")
	}
	if _, err := prctlAllThreads(prCapAmbient, prCapAmbientRaise, capNetAdmin, 0, 0); err != nil {
		fail("cannot raise NET_ADMIN ambient capability")
	}

	// Verify the exact post-drop state on every runtime thread where possible.
	if err := verifyIdsAndNoNewPrivs(); err != nil {
		fail("post-drop identity verification failed")
	}
	finalCaps, err := readCaps()
	if err != nil {
		fail("cannot read final capabilities")
	}
	finalEffective := capMask(finalCaps, func(d capUserData) uint32 { return d.Effective })
	finalPermitted := capMask(finalCaps, func(d capUserData) uint32 { return d.Permitted })
	finalInheritable := capMask(finalCaps, func(d capUserData) uint32 { return d.Inheritable })
	if finalEffective != uint64(netAdmin) || finalPermitted != uint64(netAdmin) || finalInheritable != uint64(netAdmin) {
		fail("final capability set must be NET_ADMIN only")
	}
	finalBounding, err := readBoundingCaps()
	if err != nil || finalBounding&^expected != 0 || finalBounding&(uint64(1)<<capNetAdmin) == 0 {
		fail("final bounding set is unsafe")
	}
	if err := checkAmbientCaps(uint64(1) << capNetAdmin); err != nil {
		fail("final ambient capability verification failed")
	}

	// Fixed program, fixed argv (no argv forwarding), environment forwarded as-is
	// without being interpreted by the launcher.
	_ = syscall.Exec(fixedEntrypoint, []string{fixedEntrypoint}, os.Environ())
	fail("cannot execute fixed overlay entrypoint")
}

func runHealthcheck() {
	expected := validateInitial(false)
	if err := syscall.Setgroups([]int{}); err != nil {
		fail("cannot clear supplementary groups")
	}
	if _, err := prctlAllThreads(prSetKeepCaps, 0, 0, 0, 0); err != nil {
		fail("cannot clear keepcaps flag")
	}
	if err := syscall.Setresgid(targetGID, targetGID, targetGID); err != nil {
		fail("cannot drop gid")
	}
	if err := syscall.Setresuid(targetUID, targetUID, targetUID); err != nil {
		fail("cannot drop uid")
	}
	// Health checks receive no capability at all after the irreversible uid drop.
	if err := setCapsAllThreads(0, 0, 0); err != nil {
		fail("cannot clear capabilities after uid drop")
	}
	if err := verifyIdsAndNoNewPrivs(); err != nil {
		fail("post-drop identity verification failed")
	}
	finalCaps, err := readCaps()
	if err != nil {
		fail("cannot read final capabilities")
	}
	finalEffective := capMask(finalCaps, func(d capUserData) uint32 { return d.Effective })
	finalPermitted := capMask(finalCaps, func(d capUserData) uint32 { return d.Permitted })
	finalInheritable := capMask(finalCaps, func(d capUserData) uint32 { return d.Inheritable })
	if finalEffective != 0 || finalPermitted != 0 || finalInheritable != 0 {
		fail("final capability set must be zero")
	}
	finalBounding, err := readBoundingCaps()
	if err != nil || finalBounding&^expected != 0 {
		fail("final bounding set is unsafe")
	}
	if err := checkAmbientCaps(0); err != nil {
		fail("final ambient capability verification failed")
	}
	_ = syscall.Exec(fixedHealthcheck, []string{fixedHealthcheck}, os.Environ())
	fail("cannot execute fixed overlay healthcheck")
}

func main() {
	switch purpose {
	case "entrypoint":
		runEntrypoint()
	case "health":
		runHealthcheck()
	default:
		fail("unsupported compiled launcher purpose")
	}
}
