/* ARM MPS2 + AN386 (Cortex-M4) memory map, as emulated by QEMU -M mps2-an386.
   Code SRAM 4 MB at 0x00000000, data SRAM 4 MB at 0x20000000. Everything is loaded at its
   run address (QEMU and the Unicorn harness both load ELF segments directly). */
ENTRY(Reset_Handler)

MEMORY
{
    CODE (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
    RAM  (rwx) : ORIGIN = 0x20000000, LENGTH = 4M
}

SECTIONS
{
    .text :
    {
        KEEP(*(.vectors))
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > CODE

    .ARM.exidx : { *(.ARM.exidx*) } > CODE

    .data :
    {
        *(.data*)
        . = ALIGN(4);
    } > RAM

    .bss (NOLOAD) :
    {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > RAM

    end = .;                                   /* heap start for newlib _sbrk (fips202 malloc) */
    _estack = ORIGIN(RAM) + LENGTH(RAM);
}
