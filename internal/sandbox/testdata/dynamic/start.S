.syntax unified
.cpu cortex-m4
.thumb
.section .vectors,"a"
.word 0x20001000
.word reset
.text
.global reset
.type reset,%function
.thumb_func
reset:
  ldr r0, =counter
  ldr r1, =0x1234
  str r1, [r0]
  bl work
.global work
.type work,%function
.thumb_func
work:
  nop
1: adds r2, #1
  b 1b
