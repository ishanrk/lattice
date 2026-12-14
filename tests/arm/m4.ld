ENTRY(arm_verify)
MEMORY {
  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 512K
  RAM (rw) : ORIGIN = 0x20000000, LENGTH = 128K
}
SECTIONS {
 .text : { *(.text .text.*) } > FLASH
 .rodata : { *(.rodata .rodata.*) } > FLASH
 .ARM.exidx : { *(.ARM.exidx*) } > FLASH
 .data : { *(.data .data.*) } > RAM
 .bss (NOLOAD) : { *(.bss .bss.* COMMON) } > RAM
 /DISCARD/ : { *(.comment) *(.note*) }
}
