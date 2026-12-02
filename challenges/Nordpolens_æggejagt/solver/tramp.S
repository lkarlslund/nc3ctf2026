	.text
	.globl jump_to
	/* void jump_to(void *target, void *stack): run the slide on its own stack
	   so a corrupted rsp cannot damage the sweep loop. */
jump_to:
	mov	%rsi, %rsp
	jmp	*%rdi
