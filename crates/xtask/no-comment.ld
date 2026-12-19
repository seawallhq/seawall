/* Drops the .comment section. rust-lld writes its own version and source into it, and that
   text differs between the rust-lld of macOS and of Linux, so the helper's bytes would too. */
SECTIONS { /DISCARD/ : { *(.comment) } } INSERT AFTER .text;
