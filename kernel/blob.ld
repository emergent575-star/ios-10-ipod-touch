/* Everything in one contiguous, position independent region. */
SECTIONS {
  . = BLOB_BASE;
  .blob : {
    *(.text.a6k_entry)
    *(.text .text.*)
    *(.rodata .rodata.*)
    . = ALIGN(4);
    *(.a6k_ksyms)
  }
  .forbidden : { *(.data .data.* .bss .bss.* COMMON .got .got.*) }
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) *(.ARM.attributes) }
}
