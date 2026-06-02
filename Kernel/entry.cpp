#include "imports.h"
#include "functions.h"

auto driver_entry() -> const NTSTATUS
{
	dbg("at driver entry!\n");

	auto win32k = utils::get_kernel_module("win32k.sys");

	if (!win32k) {
		dbg("win32k not found!\n");
		return STATUS_FAILED_DRIVER_ENTRY;
	}

	dbg("win32k base address: 0x%llX\n", win32k);

	//  NtUserGetPointerProprietaryId
	// __int64 (__fastcall *__fastcall NtUserGetPointerProprietaryId(unsigned int, __int64))(_QWORD, __int64)
	/*
	__int64 (__fastcall *__fastcall NtUserGetPointerProprietaryId(unsigned int a1, __int64 a2))(_QWORD, __int64)
	{
	  __int64 (__fastcall *result)(_QWORD, __int64); // rax

	  result = *(*(*(W32GetSessionState() + 136) + 624i64) + 104i64);
	  if ( result )
		return result(a1, a2);
	  return result;
	}
	*/

	// FFFFF97FFF00CE3C (win 11 22h4, 26100.1742)
	//  48 83 EC 28 48 8B 05 B5 8A (bytes for 22h1)
	//  48 89 5C 24 08 (bytes for 22h4)

	// win 10 sig (22h2)
	// 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? 4C 8B 54 24 ? 4C 89 54 24 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4 ? C3 ? ? ? ? ? ? ? ? ? 48 83 EC ? 48 8B 05 ? ? ? ? 48 85 C0 74 ? FF 15 ? ? ? ? 48 83 C4
	// win 11 sig (tested on 24h2) 
	// 48 89 5C 24 ? 57 48 83 EC ? 48 8B DA 8B F9 E8 ? ? ? ? 4C 8B 80 ? ? ? ? 49 8B 80 ? ? ? ? 48 8B 40 ? 48 85 C0 74 ? 48 8B D3 8B CF E8 ? ? ? ? 48 8B 5C 24 ? 48 83 C4 ? 5F C3 ? EB ? ? ? ? ? ? ? ? ? ? 48 89 5C 24 ? 57

	const char* win32k_sig = "\x48\x83\xEC\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x74\x00\xFF\x15\x00\x00\x00\x00\x48\x83\xC4\x00\xC3\x00\x00\x00\x00\x00\x00\x00\x00\x48\x83\xEC\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x74\x00\xFF\x15\x00\x00\x00\x00\x48\x83\xC4\x00\xC3\x00\x00\x00\x00\x00\x00\x00\x00\x48\x83\xEC\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x74\x00\xFF\x15\x00\x00\x00\x00\x48\x83\xC4\x00\xC3\x00\x00\x00\x00\x00\x00\x00\x00\x48\x83\xEC\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x85\xC0\x74\x00\x4C\x8B\x54\x24\x00\x4C\x89\x54\x24\x00\xFF\x15\x00\x00\x00\x00\x48\x83\xC4\x00\xC3\x00\x00\x00\x00\x00\x00\x00\x00\x48\x83\xEC";
	const char* win32k_mask = "xxxx?xxxxx?xxxxx????xxx????xxx?xx?????xxxxxx?xxx???x?xxx?xxxx?xxxxx??????xxxxxx?xxxx??xxxxxx?xxxxx??????xxxx??x";

	const char* w_11_win32k_sig = "\x48\x89\x5C\x24\x00\x57\x48\x83\xEC\x00\x48\x8B\xDA\x8B\xF9\xE8\x00\x00\x00\x00\x4C\x8B\x80\x00\x00\x00\x00\x49\x8B\x80\x00\x00\x00\x00\x48\x8B\x40\x00\x48\x85\xC0\x74\x00\x48\x8B\xD3\x8B\xCF\xE8\x00\x00\x00\x00\x48\x8B\x5C\x24\x00\x48\x83\xC4\x00\x5F\xC3\x00\xEB\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x48\x89\x5C\x24\x00\x57";
	const char* w_11_win32k_mask = "xxxx?xxxx?xxxxxx????xxx????xxx????xxx?xxxx?xxxxxx????xxxx?xxx?xx?x??????????xxxx?x";

	// todo: sig scan for all support

	g_ctx->hook_address = win32k + 0x664E8; // 22h1 offset

	// dbg("function addy: win32k + 0x%llX\n", offset);
	dbg("NtUserGetPointerProprietaryId: 0x%llX\n", g_ctx->hook_address);

	utils::setup_mouclasscallback(&utils::mouse);

	g_ctx->hook_pointer = *reinterpret_cast<uintptr_t*>(g_ctx->hook_address);
	*reinterpret_cast<uintptr_t*>(g_ctx->hook_address) = reinterpret_cast<uintptr_t>(&hooked_function);

	dbg("g_ctx->hook_pointer: 0x%llX\n", g_ctx->hook_pointer);

	dbg("success!\n");

	return STATUS_SUCCESS;
}