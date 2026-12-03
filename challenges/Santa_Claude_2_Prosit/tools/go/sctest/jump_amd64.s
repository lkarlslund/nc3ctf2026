#include "textflag.h"

// void jump(uintptr target)
// Jumps into the mapped sled; the shellcode's execve leaves a shell whose exit
// returns here through the saved return address.
TEXT ·jump(SB), NOSPLIT, $0-8
	MOVQ target+0(FP), AX
	JMP AX
	RET
