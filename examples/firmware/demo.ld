ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx) : ORIGIN = 0, LENGTH = 256K
    SRAM (rw)  : ORIGIN = 0x20000000, LENGTH = sram_bytes
}
stack_top = ORIGIN(SRAM) + LENGTH(SRAM);
SECTIONS {
    .vectors : { KEEP(*(.vectors)) } > FLASH
    .text : { *(.text.reset) *(.text .text.*) } > FLASH
    .rodata : { *(.rodata .rodata.*) } > FLASH
    .ARM.exidx : { *(.ARM.exidx*) } > FLASH
    .inputs ALIGN(1024) : { *(.inputs) } > FLASH
    .workspace (NOLOAD) : { *(.workspace) } > SRAM
    .extra : { *(.data .data.* .bss .bss.* COMMON) } > SRAM
    /DISCARD/ : { *(.comment) *(.note*) }
}
ASSERT(SIZEOF(.extra) == 0, "Unexpected extra writable data")
ASSERT(SIZEOF(.workspace) < LENGTH(SRAM), "No room for the stack")
