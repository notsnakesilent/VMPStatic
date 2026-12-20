//go:build windows

package main

/*
#include <windows.h>
#include <stdint.h>

static HMODULE vmpstatic_unicorn_mod = NULL;

// QEMU's Windows JIT backend handles TCG code-buffer faults in its own VEH,
// committing/unprotecting the faulted page and returning EXCEPTION_CONTINUE_EXECUTION.
// Go's lastcontinuehandler VCH on amd64 aborts on continued non-Go faults unless
// we claim them here once the page is already committed and accessible.
static LONG CALLBACK vmpstatic_unicorn_vch(PEXCEPTION_POINTERS ep) {
	if (ep && ep->ExceptionRecord &&
		ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION &&
		ep->ContextRecord != NULL) {
		if (vmpstatic_unicorn_mod != NULL) {
			HMODULE mod = NULL;
			if (GetModuleHandleExA(
					GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
					(LPCSTR)(uintptr_t)ep->ContextRecord->Rip, &mod) &&
				mod == vmpstatic_unicorn_mod) {
				return EXCEPTION_CONTINUE_EXECUTION;
			}
		}
		if (ep->ExceptionRecord->NumberParameters >= 2) {
			ULONG_PTR accessType = ep->ExceptionRecord->ExceptionInformation[0];
			void *faultAddr = (void *)ep->ExceptionRecord->ExceptionInformation[1];
			MEMORY_BASIC_INFORMATION mbi;
			if (VirtualQuery(faultAddr, &mbi, sizeof(mbi)) == sizeof(mbi) &&
				mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD) == 0) {
				DWORD p = mbi.Protect & 0xFF;
				if (accessType == 1 && (p == PAGE_READWRITE || p == PAGE_EXECUTE_READWRITE ||
					p == PAGE_WRITECOPY || p == PAGE_EXECUTE_WRITECOPY)) {
					return EXCEPTION_CONTINUE_EXECUTION;
				}
				if (accessType == 0 && (p == PAGE_READONLY || p == PAGE_READWRITE ||
					p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE)) {
					return EXCEPTION_CONTINUE_EXECUTION;
				}
			}
		}
	}
	return EXCEPTION_CONTINUE_SEARCH;
}

static void vmpstatic_init_unicorn_vch(void) {
	vmpstatic_unicorn_mod = GetModuleHandleA("libunicorn.dll");
	if (vmpstatic_unicorn_mod == NULL) {
		vmpstatic_unicorn_mod = GetModuleHandleA(NULL);
	}
	AddVectoredContinueHandler(1, vmpstatic_unicorn_vch);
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
