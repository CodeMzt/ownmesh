# JNI facade (Android `core:remote`)

Source-only facade sources in this directory:

- `ownmesh_jni.c` — thin C JNI shim over `include/ownmesh.h` (version, open, call,
  call-with-`ParcelFileDescriptor`, callback dispatch with thread attach/detach,
  callback release).
- `OwnMeshNative.kt` — reference Kotlin interface/facade showing the exact
  `detachFd()` → engine call → `finally { Os.close(fd) }` ownership pattern and
  the `FrameListener.onEvent(long, String)` callback contract.

The callback context allocation in `ownmesh_jni.c` is a reference skeleton: the
Android adapter must associate it with the session handle and release it via
`nativeReleaseCallback` on close/destroy/unload (the engine rejects callbacks
after close/destroy before this shim is invoked).

## File-descriptor ownership (normative)

1. The engine **borrows** every fd for the duration of one `mesh_call`/`mesh_open`
   invocation. It duplicates the fd internally (`F_DUPFD_CLOEXEC` on Android/Linux,
   `DuplicateHandle` on Windows), validates `fstat` regular-file, uses the duplicate
   and closes **only its duplicate** on success, error, cancellation or panic.
2. The caller **always owns and must close its original fd** on every path. Engine
   failures/cancellations never close caller fds.
3. Kotlin: obtain a `ParcelFileDescriptor` from `ContentResolver.openFileDescriptor`,
   call `detachFd()` (the PFD is detached and must not be closed again), pass the raw
   fd to the engine, and close the detached fd in `finally` (for example
   `Os.close(fd)` or `ParcelFileDescriptor.adoptFd(fd).close()`).
4. The C helper `nativeCallPfd` performs the same detach → engine call → `close(fd)`
   sequence in one cleanup path after the engine returns.
5. The callback listener is invoked on engine threads. The shim attaches the thread
   when needed and detaches it only if it attached it; exceptions raised by Kotlin are
   cleared in C so they never cross JNI. Long work belongs on the caller's dispatcher.
   Callbacks are rejected after close/destroy.

## Verification status

**Not compiled or executed in this repository snapshot.** The development
environment has no Android SDK/NDK, no C compiler and no JVM JNI host harness.
The equivalent fd ownership semantics (borrow, duplicate, close duplicate only,
caller-fd survival on success/error/panic, repeated operations without fd leaks,
handle generation checks, callback-after-destroy rejection) are tested at the Go
level in `internal/transport` (`engine_test.go`). Before a release, the Android
build must compile this shim with NDK r28, run ART `-Xcheck:jni` instrumentation
tests for handle validation, fd ownership (engine error/cancel never closes the
caller fd; detach-close in `finally`), fd reuse, payload caps, callback-after-destroy
and thread attachment, and verify 16 KiB page alignment of `libmeshremote.so`.
