#pragma once

auto readvm(_requests* in) -> bool
{
	PEPROCESS source_process = NULL;
	if (in->src_pid == 0) return STATUS_UNSUCCESSFUL;

	NTSTATUS status = PsLookupProcessByProcessId((HANDLE)in->src_pid, &source_process);
	if (status != STATUS_SUCCESS) return false;

	size_t memsize = 0;

	if (!NT_SUCCESS(utils::readprocessmemory(source_process, (void*)in->src_addr, (void*)in->dst_addr, in->size, &memsize)))
		return false;

	ObDereferenceObject(source_process);

	return true;
}

auto move_mouse(_requests* in) -> bool
{
	//hackerman https://www.unknowncheats.me/forum/members/1595354.html
	MOUSE_INPUT_DATA input;

	input.LastX = in->x;
	input.LastY = in->y;
	input.ButtonFlags = in->button_flags;

	input.ExtraInformation = 0; // todo: this is required for eac. theres some method on UC but im lazy ;-;

	KIRQL irql;
	KeRaiseIrql(DISPATCH_LEVEL, &irql);

	ULONG ret;
	utils::mouse.service_callback(utils::mouse.mouse_device, &input, (PMOUSE_INPUT_DATA)&input + 1, &ret);

	KeLowerIrql(irql);

	return true;
}


auto find_base(_requests* in) -> bool {
	PEPROCESS source_process = NULL;
	if (in->src_pid == 0) return false;

	NTSTATUS status = PsLookupProcessByProcessId((HANDLE)in->src_pid, &source_process);
	if (status != STATUS_SUCCESS) return false;

	PEB* peb = PsGetProcessPeb(source_process);
	if (!peb) {
		ObDereferenceObject(source_process);
		return false;
	}
	// easier than whatever other public methods there are 
	// this CAN be spoofed tho and doing that will infact bsod you if the address is outside of valid memory
	void* base_address = peb->image_base_address;

	if (base_address) {
		*(void**)in->dst_addr = base_address;
	}

	ObDereferenceObject(source_process);

	return base_address != NULL;
}


auto requesthandler(_requests* pstruct) -> bool
{
	switch (pstruct->request_key) {

	case DRIVER_BASE:
		return find_base(pstruct);

	case DRIVER_READVM:
		return readvm(pstruct);
	case DRIVER_MOUSE:
		return move_mouse(pstruct);
	default:
		break;
	}

	return true;
}

auto hooked_function(uintptr_t rcx) -> void
{

	_requests* in = (_requests*)rcx; // invalid calls or invalid structs = bsod with this btw 🥹

	// todo: handle malformed requests (not ours)
	requesthandler(in);
}
