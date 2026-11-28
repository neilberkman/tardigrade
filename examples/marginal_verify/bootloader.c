#include <stdint.h>

#define EXEC_BASE          ((uintptr_t)0x0000C000u)
#define STAGING_BASE       ((uintptr_t)0x0000D000u)
#define METADATA_BASE      ((uintptr_t)0x0000E000u)
#define IMAGE_SIZE         256u
#define PENDING_VALUE      0x50454E44u
#define VERIFIED_VALUE     0x56455249u
#define SCB_VTOR           (*(volatile uint32_t *)0xE000ED08u)
#define NVMC_CONFIG        (*(volatile uint32_t *)0x4001E504u)
#define NVMC_REN           0u
#define NVMC_WEN           1u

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

__attribute__((noreturn))
static void reject_image(void)
{
    __asm volatile("udf #0");
    halt_handler();
}

static uint32_t crc32(const volatile uint8_t *data, uint32_t length)
{
    uint32_t crc = 0xFFFFFFFFu;
    for(uint32_t index = 0; index < length; ++index) {
        crc ^= data[index];
        for(uint32_t bit = 0; bit < 8; ++bit) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static void copy_image(void)
{
    volatile uint32_t *destination = (volatile uint32_t *)EXEC_BASE;
    const volatile uint32_t *source = (const volatile uint32_t *)STAGING_BASE;
    for(uint32_t index = 0; index < IMAGE_SIZE / sizeof(uint32_t); ++index) {
        NVMC_CONFIG = NVMC_WEN;
        destination[index] = source[index];
        __asm volatile("dsb" ::: "memory");
        NVMC_CONFIG = NVMC_REN;
    }
}

static void program_word(volatile uint32_t *destination, uint32_t value)
{
    NVMC_CONFIG = NVMC_WEN;
    *destination = value;
    __asm volatile("dsb" ::: "memory");
    NVMC_CONFIG = NVMC_REN;
}

static void start_image(void)
{
    uint32_t stack = *(const volatile uint32_t *)(EXEC_BASE + 0u);
    uint32_t reset = *(const volatile uint32_t *)(EXEC_BASE + 4u);
    void (*entry)(void) = (void (*)(void))reset;
    SCB_VTOR = (uint32_t)EXEC_BASE;
    __asm volatile("dsb" ::: "memory");
    __asm volatile("isb" ::: "memory");
    __asm volatile("msr msp, %0" : : "r"(stack) : "memory");
    entry();
}

void reset_handler(void)
{
    volatile uint32_t *pending = (volatile uint32_t *)(METADATA_BASE + 0u);
    volatile uint32_t *expected_crc = (volatile uint32_t *)(METADATA_BASE + 4u);
    volatile uint32_t *verified = (volatile uint32_t *)(METADATA_BASE + 8u);

    if(*pending == PENDING_VALUE) {
        copy_image();
        if(crc32((const volatile uint8_t *)EXEC_BASE, IMAGE_SIZE) != *expected_crc) {
            reject_image();
        }
        program_word(verified, VERIFIED_VALUE);
        program_word(pending, 0u);
    }

    if(*verified == VERIFIED_VALUE
        && crc32((const volatile uint8_t *)EXEC_BASE, IMAGE_SIZE) == *expected_crc) {
        start_image();
    }
    reject_image();
}
