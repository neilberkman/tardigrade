#include <stdint.h>

#define BOOT_MARKER (*(volatile uint32_t *)0x20000000u)
#define BOOT_MARKER_VALUE 0xA11CE55Au

extern uint32_t __stack_top;

void reset_handler(void);
static void halt_handler(void);

__attribute__((section(".isr_vector")))
const void *vectors[] = {
    &__stack_top, reset_handler, halt_handler, halt_handler,
    halt_handler, halt_handler, halt_handler, 0,
    0, 0, 0, halt_handler,
    halt_handler, 0, halt_handler, halt_handler,
};

static void halt_handler(void)
{
    for(;;) {
        __asm volatile("wfi");
    }
}

void reset_handler(void)
{
    BOOT_MARKER = BOOT_MARKER_VALUE;
    halt_handler();
}
