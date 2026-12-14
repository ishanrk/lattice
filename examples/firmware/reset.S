.syntax unified
.cpu cortex-m4
.thumb
.global sram_bytes
.equ sram_bytes, SRAM_BYTES

/* Only the initial SP and reset handler are needed in the emulator. */
.section .vectors, "a", %progbits
.word stack_top
.word Reset_Handler

.section .text.reset, "ax", %progbits
.global Reset_Handler
.thumb_func
Reset_Handler:
    bl verify_image
.global demo_stop
demo_stop:
    b demo_stop             /* Host stops at this address and reads r0. */

/* Generated files contain only public inputs. */
.section .inputs, "a", %progbits
.global public_key, signature, payload
public_key:
#ifdef FIXED_KEY_BYTES
    .incbin "fixed.bin"
#else
    .incbin "pk.bin"
#endif
signature:
    .incbin "sig.bin"
payload:
    .incbin "image.bin"
