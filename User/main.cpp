#include "imports.h"

auto cachethread() -> void
{
	auto base = driver.base();
	printf("base: 0x%p\n", base);

	while (true)
	{
		auto fakedatamodel = driver.read<uintptr_t>(base + 0x8006f88);

		g_cache->datamodel = driver.read<uintptr_t>(fakedatamodel + 0x1c0);
		//								 ^ technically its own class but im not implementing allat for a POC driver ;-;

		printf("fakedatamodel: 0x%p\n", fakedatamodel);

		printf("currentdatamodel: 0x%p\n", g_cache->datamodel);

		Sleep(2000);
	}
}

auto main() -> const NTSTATUS
{
	auto process = utils::getprocessid(L"RobloxPlayerBeta.exe");

	printf("processid: %i\n", process);

	if (process != 0)
	{
		driver.initdriver(process);
		std::thread(cachethread).detach();
	}

	getchar();
	return 0;
}
