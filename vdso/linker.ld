PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .hash : { HIDDEN(__vvar = . - SIZEOF_HEADERS - 0x1000); *(.hash) } :text
    .gnu.hash : { *(.gnu.hash) } :text
    .dynsym : { *(.dynsym) } :text
    .dynstr : { *(.dynstr) } :text
    .gnu.version : { *(.gnu.version) } :text
    .gnu.version_d : { *(.gnu.version_d) } :text
    .dynamic : { *(.dynamic) } :text :dynamic
    .text : { *(.text*) } :text
    .rodata : { *(.rodata*) } :text
    .shstrtab : { *(.shstrtab) }
    /DISCARD/ : { *(.comment) }
}
