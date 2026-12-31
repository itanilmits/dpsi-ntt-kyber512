/* STM32L4R5ZI (NUCLEO-L4R5ZI): 2 MB flash at 0x08000000; SRAM1 (192 KB) + SRAM2 (64 KB) +
   SRAM3 (384 KB) = 640 KB contiguous at 0x20000000. Code and constants run from flash, as on a
   real device; .data is stored in flash (LMA) and copied to RAM by Reset_Handler. */
ENTRY(Reset_Handler)

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 2048K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 640K
}

SECTIONS
{
    .text :
    {
        KEEP(*(.vectors))
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > FLASH

    .ARM.exidx : { *(.ARM.exidx*) } > FLASH

    .data :
    {
        __data_start = .;
        *(.data*)
        . = ALIGN(4);
        __data_end = .;
    } > RAM AT > FLASH
    __data_load = LOADADDR(.data);

    .bss (NOLOAD) :
    {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > RAM

    end = .;                                   /* heap start for newlib _sbrk */
    _estack = ORIGIN(RAM) + LENGTH(RAM);
}
