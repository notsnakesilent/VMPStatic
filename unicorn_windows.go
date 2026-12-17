//go:build windows

package main

/*
#include <windows.h>
#include <stdint.h>

static HMODULE vmpstatic_unicorn_mod = NULL;

// QEMU's Windows JIT backend handles code-buffer faults in its own VEH;
// claim it here so Go's VCH doesn't treat the continued exception as fatal.
static LONG CALLBACK vmpstatic_unicorn_vch(PEXCEPTION_POINTERS ep) {
	if (ep && ep->ExceptionRecord &&
		ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
		vmpstatic_unicorn_mod != NULL && ep->ContextRecord != NULL) {
		HMODULE mod = NULL;
		if (GetModuleHandleExA(
				GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				(LPCSTR)(uintptr_t)ep->ContextRecord->Rip, &mod) &&
			mod == vmpstatic_unicorn_mod) {
			return EXCEPTION_CONTINUE_EXECUTION;
		}
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

static void vmpstatic_init_unicorn_vch(void) {
	vmpstatic_unicorn_mod = GetModuleHandleA("libunicorn.dll");
	if (vmpstatic_unicorn_mod == NULL) {
		vmpstatic_unicorn_mod = GetModuleHandleA(NULL);
	}
	if (vmpstatic_unicorn_mod != NULL) {
		AddVectoredContinueHandler(1, vmpstatic_unicorn_vch);
	}
}
*/
import "C"
import "sync"

var unicornVCHOnce sync.Once

func ensureUnicornReady() {
	unicornVCHOnce.Do(func() {
		C.vmpstatic_init_unicorn_vch()
	})
}
