// SPDX-License-Identifier: GPL-2.0-only
/* Print raw KTAP for the host scenario, including individual DMA results. */
#include <stdint.h>
#include <lkl_host.h>

int main(void)
{
	int ret;

	if (lkl_init(&lkl_host_ops))
		return 1;
	ret = lkl_start_kernel("mem=64M loglevel=8 kunit.enable=1 kunit.filter_glob=lkl_pci");
	if (!ret)
		ret = lkl_sys_halt();
	lkl_cleanup();
	return ret != 0;
}
