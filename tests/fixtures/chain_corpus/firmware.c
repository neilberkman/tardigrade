#include <stdint.h>

#define BOOT_BASE        UINT32_C(0x10000000)
#define EXEC_BASE        UINT32_C(0x10100000)
#define TARGET           (*(volatile uint64_t *)UINT32_C(0x10100140))
#define PROGRESS         (*(volatile uint64_t *)UINT32_C(0x10100148))
#define PRE_A            (*(volatile uint64_t *)UINT32_C(0x10100100))
#define PRE_B            (*(volatile uint64_t *)UINT32_C(0x10100108))
#define INSERT_X         (*(volatile uint64_t *)UINT32_C(0x10100110))
#define INSERT_Y         (*(volatile uint64_t *)UINT32_C(0x10100118))
#define INSERT_Z         (*(volatile uint64_t *)UINT32_C(0x10100120))
#define SUCCESS_MARKER   (*(volatile uint32_t *)UINT32_C(0x20000100))
#define UPDATE_REQUEST   (*(volatile uint32_t *)UINT32_C(0x20000400))
#define VTOR             (*(volatile uint32_t *)UINT32_C(0xE000ED08))

#define TARGET_VALUE     UINT64_C(0x5441524745544F4B)
#define TARGET_PENDING   UINT64_C(0x50454E44494E4721)
#define PROGRESS_DONE    UINT64_C(0x50524F4752455353)
#define UPDATE_MAGIC     UINT32_C(0x434F5250)
#define SUCCESS_VALUE    UINT32_C(0x43484149)

extern uint32_t __stack_top;

void Reset_Handler(void);
void Default_Handler(void);

__attribute__((section(".isr_vector")))
const void *vector_table[] = {
    &__stack_top,
    Reset_Handler,
    Default_Handler,
};

void Default_Handler(void)
{
    for(;;)
    {
        __asm volatile("wfi");
    }
}

__attribute__((noinline))
static void write_target_pending(void)
{
    TARGET = TARGET_PENDING;
}

__attribute__((noinline))
static void commit_target(void)
{
    TARGET = TARGET_VALUE;
}

__attribute__((noinline))
static void perform_update(void)
{
#ifdef SHIFT_WRITES
    INSERT_X = UINT64_C(0x5858585858585858);
    INSERT_Y = UINT64_C(0x5959595959595959);
    INSERT_Z = UINT64_C(0x5A5A5A5A5A5A5A5A);
    PRE_B = UINT64_C(0x4242424242424242);
#else
    PRE_A = UINT64_C(0x4141414141414141);
    PRE_B = UINT64_C(0x4242424242424242);
#endif
#ifndef REMOVE_TARGET_WRITE
    write_target_pending();
#endif
    commit_target();
    PROGRESS = PROGRESS_DONE;
}

void Reset_Handler(void)
{
    VTOR = BOOT_BASE;
    uint32_t update_requested = UPDATE_REQUEST == UPDATE_MAGIC;
    if(update_requested)
    {
        UPDATE_REQUEST = 0;
        perform_update();
    }
    else if(PROGRESS != PROGRESS_DONE)
    {
#ifdef FIX_RECOVERY
        commit_target();
#else
        /* Early cuts resume safely; the defect loses only the target write. */
        if(PRE_B != UINT64_C(0x4242424242424242))
        {
            commit_target();
        }
#endif
        PROGRESS = PROGRESS_DONE;
    }

    if(TARGET == TARGET_VALUE)
    {
        SUCCESS_MARKER = SUCCESS_VALUE;
        VTOR = EXEC_BASE;
    }
    for(;;)
    {
        __asm volatile("wfi");
    }
}
