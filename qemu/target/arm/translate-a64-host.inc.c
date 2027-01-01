/*
 * Unidbg: on an arm64 host the instructions of A64 that calculate with vector registers only run as they are, with the
 * registers that TCG has allocated. QEMU calls a function for many of them, and softfloat for all with floating point.
 *
 * The results are the ones of the guest's processor as they do not depend on anything else:
 *  - FPCR has its default value in the code of the host. While the guest has another mode (the bit FPCR of the flags of a
 *    block) instructions that depend on it are left to softfloat.
 *  - The exceptions and FPSR.QC come together in the FPSR of the host, see collect_host_fpsr.
 *
 * Each encoding in these tables is allocated, and a processor without the extension has an undefined instruction, the
 * guest's as well as the host's. What is not in a table is QEMU's.
 */

/* What the operands are */
typedef enum HostKind {
    HOST_NONE,     /* not in the table */
    HOST_N,        /* Vd = f(Vn) */
    HOST_NM,       /* Vd = f(Vn, Vm) */
    HOST_NMA,      /* Vd = f(Vn, Vm, Va) */
    HOST_DN,       /* Vd = f(Vd, Vn) */
    HOST_DNM,      /* Vd = f(Vd, Vn, Vm) */
    HOST_N_2,      /* as HOST_N, and as HOST_DN with Q, which writes the upper half only */
    HOST_NM_2,     /* the same for HOST_NM and HOST_DNM */
    HOST_TO_R,     /* Rd = f(Vn) */
    HOST_FROM_R,   /* Vd = f(Rn) */
    HOST_D,        /* Vd = an immediate */
    HOST_DD,       /* Vd = f(Vd) */
    HOST_DR,       /* Vd = f(Vd, Rn) */
    HOST_CSEL,     /* Vd = condition ? Vn : Vm */
    HOST_TABLE,    /* Vd = f(Vd, Vn and the following registers, Vm), TBL and TBX with more than one register */
} HostKind;

enum {
    HOST_FP = 1,     /* depends on FPCR */
    HOST_HALF = 2,   /* the size of the group for 16 bits does not need FP16 */
    HOST_LOW = 4,    /* Rm has 4 bits, as the elements have 16 bits */
};

typedef struct HostInsn {
    uint8_t sizes;   /* a bit for each size << 1 | Q */
    uint8_t kind;
    uint8_t flags;
    uint32_t feature;
} HostInsn;

/* Where the size is */
typedef enum HostSize {
    HOST_SIZE,       /* in the bits 23 and 22 */
    HOST_IMMH,       /* the highest bit of immh */
    HOST_IMM5,       /* the lowest bit of imm5 */
} HostSize;

typedef struct HostGroup {
    uint32_t value, mask;
    const HostInsn *insns;   /* by U, if has_u, and the bits of the opcode */
    uint8_t shift, bits;
    bool has_u;
    uint8_t size;            /* HostSize */
    uint8_t half;            /* the sizes that are for floating point of 16 bits */
    bool only_fp;            /* all of them, not only those with HOST_FP, are for floating point */
} HostGroup;

/* The sizes of vectors, 8 to 64 bits. The last one is for Q only. */
#define V_B 0x03
#define V_BH 0x0f
#define V_HS 0x3c
#define V_BHS 0x3f
#define V_BHSD 0xbf
#define V_S 0x30
/* With floating point for bit 23 = 0 and for bit 23 = 1 */
#define V_F0 0x0b
#define V_F1 0xb0
#define V_F01 (V_F0 | V_F1)
/* FP16, where bit 22 is 1 */
#define V_H0 0x0c
#define V_H1 0xc0
#define V_H01 (V_H0 | V_H1)
/* Of scalars, which have 1 where vectors have Q */
#define S_D 0x80
#define S_HS 0x28
#define S_BHS 0x2a
#define S_BHSD 0xaa
#define S_HSD 0xa8
#define S_F0 0x0a
#define S_F1 0xa0
#define S_F01 (S_F0 | S_F1)
#define S_H0 0x08
#define S_H1 0x80
#define S_H01 (S_H0 | S_H1)
/* Of the instructions for scalars that only have floating point, where this bit is 0 */
#define F_S 0x01
#define F_D 0x04
#define F_H 0x40
#define F_SDH (F_S | F_D | F_H)

/* The second half of a table is for U = 1 */
#define U5(opcode) (1 << 5 | (opcode))
#define U4(opcode) (1 << 4 | (opcode))
#define U3(opcode) (1 << 3 | (opcode))

static const HostInsn host_three_same[64] = {
    [0x00] = {V_BHS, HOST_NM},               /* SHADD */
    [0x01] = {V_BHSD, HOST_NM},              /* SQADD */
    [0x02] = {V_BHS, HOST_NM},               /* SRHADD */
    [0x03] = {0xff, HOST_NM},                /* AND, BIC, ORR, ORN */
    [0x04] = {V_BHS, HOST_NM},               /* SHSUB */
    [0x05] = {V_BHSD, HOST_NM},              /* SQSUB */
    [0x06] = {V_BHSD, HOST_NM},              /* CMGT */
    [0x07] = {V_BHSD, HOST_NM},              /* CMGE */
    [0x08] = {V_BHSD, HOST_NM},              /* SSHL */
    [0x09] = {V_BHSD, HOST_NM},              /* SQSHL */
    [0x0a] = {V_BHSD, HOST_NM},              /* SRSHL */
    [0x0b] = {V_BHSD, HOST_NM},              /* SQRSHL */
    [0x0c] = {V_BHS, HOST_NM},               /* SMAX */
    [0x0d] = {V_BHS, HOST_NM},               /* SMIN */
    [0x0e] = {V_BHS, HOST_NM},               /* SABD */
    [0x0f] = {V_BHS, HOST_DNM},              /* SABA */
    [0x10] = {V_BHSD, HOST_NM},              /* ADD */
    [0x11] = {V_BHSD, HOST_NM},              /* CMTST */
    [0x12] = {V_BHS, HOST_DNM},              /* MLA */
    [0x13] = {V_BHS, HOST_NM},               /* MUL */
    [0x14] = {V_BHS, HOST_NM},               /* SMAXP */
    [0x15] = {V_BHS, HOST_NM},               /* SMINP */
    [0x16] = {V_HS, HOST_NM},                /* SQDMULH */
    [0x17] = {V_BHSD, HOST_NM},              /* ADDP */
    [0x18] = {V_F01, HOST_NM, HOST_FP},      /* FMAXNM, FMINNM */
    [0x19] = {V_F01, HOST_DNM, HOST_FP},     /* FMLA, FMLS */
    [0x1a] = {V_F01, HOST_NM, HOST_FP},      /* FADD, FSUB */
    [0x1b] = {V_F0, HOST_NM, HOST_FP},       /* FMULX */
    [0x1c] = {V_F0, HOST_NM, HOST_FP},       /* FCMEQ */
    [0x1d] = {0x33, HOST_DNM, HOST_FP, HOST_FHM}, /* FMLAL, FMLSL */
    [0x1e] = {V_F01, HOST_NM, HOST_FP},      /* FMAX, FMIN */
    [0x1f] = {V_F01, HOST_NM, HOST_FP},      /* FRECPS, FRSQRTS */
    [U5(0x00)] = {V_BHS, HOST_NM},           /* UHADD */
    [U5(0x01)] = {V_BHSD, HOST_NM},          /* UQADD */
    [U5(0x02)] = {V_BHS, HOST_NM},           /* URHADD */
    [U5(0x03)] = {0xfc, HOST_DNM},           /* BSL, BIT, BIF */
    [U5(0x04)] = {V_BHS, HOST_NM},           /* UHSUB */
    [U5(0x05)] = {V_BHSD, HOST_NM},          /* UQSUB */
    [U5(0x06)] = {V_BHSD, HOST_NM},          /* CMHI */
    [U5(0x07)] = {V_BHSD, HOST_NM},          /* CMHS */
    [U5(0x08)] = {V_BHSD, HOST_NM},          /* USHL */
    [U5(0x09)] = {V_BHSD, HOST_NM},          /* UQSHL */
    [U5(0x0a)] = {V_BHSD, HOST_NM},          /* URSHL */
    [U5(0x0b)] = {V_BHSD, HOST_NM},          /* UQRSHL */
    [U5(0x0c)] = {V_BHS, HOST_NM},           /* UMAX */
    [U5(0x0d)] = {V_BHS, HOST_NM},           /* UMIN */
    [U5(0x0e)] = {V_BHS, HOST_NM},           /* UABD */
    [U5(0x0f)] = {V_BHS, HOST_DNM},          /* UABA */
    [U5(0x10)] = {V_BHSD, HOST_NM},          /* SUB */
    [U5(0x11)] = {V_BHSD, HOST_NM},          /* CMEQ */
    [U5(0x12)] = {V_BHS, HOST_DNM},          /* MLS */
    [U5(0x13)] = {V_B, HOST_NM},             /* PMUL */
    [U5(0x14)] = {V_BHS, HOST_NM},           /* UMAXP */
    [U5(0x15)] = {V_BHS, HOST_NM},           /* UMINP */
    [U5(0x16)] = {V_HS, HOST_NM},            /* SQRDMULH */
    [U5(0x18)] = {V_F01, HOST_NM, HOST_FP},  /* FMAXNMP, FMINNMP */
    [U5(0x19)] = {0x33, HOST_DNM, HOST_FP, HOST_FHM}, /* FMLAL2, FMLSL2 */
    [U5(0x1a)] = {V_F01, HOST_NM, HOST_FP},  /* FADDP, FABD */
    [U5(0x1b)] = {V_F0, HOST_NM, HOST_FP},   /* FMUL */
    [U5(0x1c)] = {V_F01, HOST_NM, HOST_FP},  /* FCMGE, FCMGT */
    [U5(0x1d)] = {V_F01, HOST_NM, HOST_FP},  /* FACGE, FACGT */
    [U5(0x1e)] = {V_F01, HOST_NM, HOST_FP},  /* FMAXP, FMINP */
    [U5(0x1f)] = {V_F0, HOST_NM, HOST_FP},   /* FDIV */
};

static const HostInsn host_eor[1] = {{V_B, HOST_NM}};

static const HostInsn host_scalar_three_same[64] = {
    [0x01] = {S_BHSD, HOST_NM},              /* SQADD */
    [0x05] = {S_BHSD, HOST_NM},              /* SQSUB */
    [0x06] = {S_D, HOST_NM},                 /* CMGT */
    [0x07] = {S_D, HOST_NM},                 /* CMGE */
    [0x08] = {S_D, HOST_NM},                 /* SSHL */
    [0x09] = {S_BHSD, HOST_NM},              /* SQSHL */
    [0x0a] = {S_D, HOST_NM},                 /* SRSHL */
    [0x0b] = {S_BHSD, HOST_NM},              /* SQRSHL */
    [0x10] = {S_D, HOST_NM},                 /* ADD */
    [0x11] = {S_D, HOST_NM},                 /* CMTST */
    [0x16] = {S_HS, HOST_NM},                /* SQDMULH */
    [0x1b] = {S_F0, HOST_NM, HOST_FP},       /* FMULX */
    [0x1c] = {S_F0, HOST_NM, HOST_FP},       /* FCMEQ */
    [0x1f] = {S_F01, HOST_NM, HOST_FP},      /* FRECPS, FRSQRTS */
    [U5(0x01)] = {S_BHSD, HOST_NM},          /* UQADD */
    [U5(0x05)] = {S_BHSD, HOST_NM},          /* UQSUB */
    [U5(0x06)] = {S_D, HOST_NM},             /* CMHI */
    [U5(0x07)] = {S_D, HOST_NM},             /* CMHS */
    [U5(0x08)] = {S_D, HOST_NM},             /* USHL */
    [U5(0x09)] = {S_BHSD, HOST_NM},          /* UQSHL */
    [U5(0x0a)] = {S_D, HOST_NM},             /* URSHL */
    [U5(0x0b)] = {S_BHSD, HOST_NM},          /* UQRSHL */
    [U5(0x10)] = {S_D, HOST_NM},             /* SUB */
    [U5(0x11)] = {S_D, HOST_NM},             /* CMEQ */
    [U5(0x16)] = {S_HS, HOST_NM},            /* SQRDMULH */
    [U5(0x1a)] = {S_F1, HOST_NM, HOST_FP},   /* FABD */
    [U5(0x1c)] = {S_F01, HOST_NM, HOST_FP},  /* FCMGE, FCMGT */
    [U5(0x1d)] = {S_F01, HOST_NM, HOST_FP},  /* FACGE, FACGT */
};

static const HostInsn host_three_same_fp16[16] = {
    [0] = {V_H01, HOST_NM, HOST_FP},         /* FMAXNM, FMINNM */
    [1] = {V_H01, HOST_DNM, HOST_FP},        /* FMLA, FMLS */
    [2] = {V_H01, HOST_NM, HOST_FP},         /* FADD, FSUB */
    [3] = {V_H0, HOST_NM, HOST_FP},          /* FMULX */
    [4] = {V_H0, HOST_NM, HOST_FP},          /* FCMEQ */
    [6] = {V_H01, HOST_NM, HOST_FP},         /* FMAX, FMIN */
    [7] = {V_H01, HOST_NM, HOST_FP},         /* FRECPS, FRSQRTS */
    [U3(0)] = {V_H01, HOST_NM, HOST_FP},     /* FMAXNMP, FMINNMP */
    [U3(2)] = {V_H01, HOST_NM, HOST_FP},     /* FADDP, FABD */
    [U3(3)] = {V_H0, HOST_NM, HOST_FP},      /* FMUL */
    [U3(4)] = {V_H01, HOST_NM, HOST_FP},     /* FCMGE, FCMGT */
    [U3(5)] = {V_H01, HOST_NM, HOST_FP},     /* FACGE, FACGT */
    [U3(6)] = {V_H01, HOST_NM, HOST_FP},     /* FMAXP, FMINP */
    [U3(7)] = {V_H0, HOST_NM, HOST_FP},      /* FDIV */
};

static const HostInsn host_scalar_three_same_fp16[16] = {
    [3] = {S_H0, HOST_NM, HOST_FP},          /* FMULX */
    [4] = {S_H0, HOST_NM, HOST_FP},          /* FCMEQ */
    [7] = {S_H01, HOST_NM, HOST_FP},         /* FRECPS, FRSQRTS */
    [U3(2)] = {S_H1, HOST_NM, HOST_FP},      /* FABD */
    [U3(4)] = {S_H01, HOST_NM, HOST_FP},     /* FCMGE, FCMGT */
    [U3(5)] = {S_H01, HOST_NM, HOST_FP},     /* FACGE, FACGT */
};

static const HostInsn host_three_same_extra[32] = {
    [0x2] = {V_S, HOST_DNM, 0, HOST_DP},         /* SDOT */
    [U4(0x0)] = {V_HS, HOST_DNM, 0, HOST_RDM},   /* SQRDMLAH */
    [U4(0x1)] = {V_HS, HOST_DNM, 0, HOST_RDM},   /* SQRDMLSH */
    [U4(0x2)] = {V_S, HOST_DNM, 0, HOST_DP},     /* UDOT */
    [U4(0x8)] = {0xbc, HOST_DNM, HOST_FP, HOST_FCMA}, /* FCMLA, with each rotation */
    [U4(0x9)] = {0xbc, HOST_DNM, HOST_FP, HOST_FCMA},
    [U4(0xa)] = {0xbc, HOST_DNM, HOST_FP, HOST_FCMA},
    [U4(0xb)] = {0xbc, HOST_DNM, HOST_FP, HOST_FCMA},
    [U4(0xc)] = {0xbc, HOST_NM, HOST_FP, HOST_FCMA},  /* FCADD */
    [U4(0xe)] = {0xbc, HOST_NM, HOST_FP, HOST_FCMA},
};

static const HostInsn host_scalar_three_same_extra[32] = {
    [U4(0x0)] = {S_HS, HOST_DNM, 0, HOST_RDM},   /* SQRDMLAH */
    [U4(0x1)] = {S_HS, HOST_DNM, 0, HOST_RDM},   /* SQRDMLSH */
};

static const HostInsn host_three_diff[32] = {
    [0x0] = {V_BHS, HOST_NM},                /* SADDL */
    [0x1] = {V_BHS, HOST_NM},                /* SADDW */
    [0x2] = {V_BHS, HOST_NM},                /* SSUBL */
    [0x3] = {V_BHS, HOST_NM},                /* SSUBW */
    [0x4] = {V_BHS, HOST_NM_2},              /* ADDHN */
    [0x5] = {V_BHS, HOST_DNM},               /* SABAL */
    [0x6] = {V_BHS, HOST_NM_2},              /* SUBHN */
    [0x7] = {V_BHS, HOST_NM},                /* SABDL */
    [0x8] = {V_BHS, HOST_DNM},               /* SMLAL */
    [0x9] = {V_HS, HOST_DNM},                /* SQDMLAL */
    [0xa] = {V_BHS, HOST_DNM},               /* SMLSL */
    [0xb] = {V_HS, HOST_DNM},                /* SQDMLSL */
    [0xc] = {V_BHS, HOST_NM},                /* SMULL */
    [0xd] = {V_HS, HOST_NM},                 /* SQDMULL */
    [0xe] = {V_B, HOST_NM},                  /* PMULL */
    [U4(0x0)] = {V_BHS, HOST_NM},            /* UADDL */
    [U4(0x1)] = {V_BHS, HOST_NM},            /* UADDW */
    [U4(0x2)] = {V_BHS, HOST_NM},            /* USUBL */
    [U4(0x3)] = {V_BHS, HOST_NM},            /* USUBW */
    [U4(0x4)] = {V_BHS, HOST_NM_2},          /* RADDHN */
    [U4(0x5)] = {V_BHS, HOST_DNM},           /* UABAL */
    [U4(0x6)] = {V_BHS, HOST_NM_2},          /* RSUBHN */
    [U4(0x7)] = {V_BHS, HOST_NM},            /* UABDL */
    [U4(0x8)] = {V_BHS, HOST_DNM},           /* UMLAL */
    [U4(0xa)] = {V_BHS, HOST_DNM},           /* UMLSL */
    [U4(0xc)] = {V_BHS, HOST_NM},            /* UMULL */
};

/* With the size of 64 bits */
static const HostInsn host_pmull[1] = {{0xc0, HOST_NM, 0, HOST_PMULL}};

static const HostInsn host_scalar_three_diff[32] = {
    [0x9] = {S_HS, HOST_DNM},                /* SQDMLAL */
    [0xb] = {S_HS, HOST_DNM},                /* SQDMLSL */
    [0xd] = {S_HS, HOST_NM},                 /* SQDMULL */
};

static const HostInsn host_two_misc[64] = {
    [0x00] = {V_BHS, HOST_N},                /* REV64 */
    [0x01] = {V_B, HOST_N},                  /* REV16 */
    [0x02] = {V_BHS, HOST_N},                /* SADDLP */
    [0x03] = {V_BHSD, HOST_DN},              /* SUQADD */
    [0x04] = {V_BHS, HOST_N},                /* CLS */
    [0x05] = {V_B, HOST_N},                  /* CNT */
    [0x06] = {V_BHS, HOST_DN},               /* SADALP */
    [0x07] = {V_BHSD, HOST_N},               /* SQABS */
    [0x08] = {V_BHSD, HOST_N},               /* CMGT with 0 */
    [0x09] = {V_BHSD, HOST_N},               /* CMEQ with 0 */
    [0x0a] = {V_BHSD, HOST_N},               /* CMLT with 0 */
    [0x0b] = {V_BHSD, HOST_N},               /* ABS */
    [0x0c] = {V_F1, HOST_N, HOST_FP},        /* FCMGT with 0 */
    [0x0d] = {V_F1, HOST_N, HOST_FP},        /* FCMEQ with 0 */
    [0x0e] = {V_F1, HOST_N, HOST_FP},        /* FCMLT with 0 */
    [0x0f] = {V_F1, HOST_N},                 /* FABS */
    [0x12] = {V_BHS, HOST_N_2},              /* XTN */
    [0x14] = {V_BHS, HOST_N_2},              /* SQXTN */
    [0x16] = {V_BH, HOST_N_2, HOST_FP},      /* FCVTN */
    [0x17] = {V_BH, HOST_N, HOST_FP},        /* FCVTL */
    [0x18] = {V_F01, HOST_N, HOST_FP},       /* FRINTN, FRINTP */
    [0x19] = {V_F01, HOST_N, HOST_FP},       /* FRINTM, FRINTZ */
    [0x1a] = {V_F01, HOST_N, HOST_FP},       /* FCVTNS, FCVTPS */
    [0x1b] = {V_F01, HOST_N, HOST_FP},       /* FCVTMS, FCVTZS */
    [0x1c] = {V_F0 | V_S, HOST_N, HOST_FP},  /* FCVTAS, URECPE */
    [0x1d] = {V_F01, HOST_N, HOST_FP},       /* SCVTF, FRECPE */
    [U5(0x00)] = {V_BH, HOST_N},             /* REV32 */
    [U5(0x02)] = {V_BHS, HOST_N},            /* UADDLP */
    [U5(0x03)] = {V_BHSD, HOST_DN},          /* USQADD */
    [U5(0x04)] = {V_BHS, HOST_N},            /* CLZ */
    [U5(0x05)] = {V_BH, HOST_N},             /* NOT, RBIT */
    [U5(0x06)] = {V_BHS, HOST_DN},           /* UADALP */
    [U5(0x07)] = {V_BHSD, HOST_N},           /* SQNEG */
    [U5(0x08)] = {V_BHSD, HOST_N},           /* CMGE with 0 */
    [U5(0x09)] = {V_BHSD, HOST_N},           /* CMLE with 0 */
    [U5(0x0b)] = {V_BHSD, HOST_N},           /* NEG */
    [U5(0x0c)] = {V_F1, HOST_N, HOST_FP},    /* FCMGE with 0 */
    [U5(0x0d)] = {V_F1, HOST_N, HOST_FP},    /* FCMLE with 0 */
    [U5(0x0f)] = {V_F1, HOST_N},             /* FNEG */
    [U5(0x12)] = {V_BHS, HOST_N_2},          /* SQXTUN */
    [U5(0x13)] = {V_BHS, HOST_N},            /* SHLL */
    [U5(0x14)] = {V_BHS, HOST_N_2},          /* UQXTN */
    [U5(0x16)] = {0x0c, HOST_N_2, HOST_FP},  /* FCVTXN */
    [U5(0x18)] = {V_F0, HOST_N, HOST_FP},    /* FRINTA */
    [U5(0x19)] = {V_F01, HOST_N, HOST_FP},   /* FRINTX, FRINTI */
    [U5(0x1a)] = {V_F01, HOST_N, HOST_FP},   /* FCVTNU, FCVTPU */
    [U5(0x1b)] = {V_F01, HOST_N, HOST_FP},   /* FCVTMU, FCVTZU */
    [U5(0x1c)] = {V_F0 | V_S, HOST_N, HOST_FP}, /* FCVTAU, URSQRTE */
    [U5(0x1d)] = {V_F01, HOST_N, HOST_FP},   /* UCVTF, FRSQRTE */
    [U5(0x1f)] = {V_F1, HOST_N, HOST_FP},    /* FSQRT */
};

static const HostInsn host_scalar_two_misc[64] = {
    [0x03] = {S_BHSD, HOST_DN},              /* SUQADD */
    [0x07] = {S_BHSD, HOST_N},               /* SQABS */
    [0x08] = {S_D, HOST_N},                  /* CMGT with 0 */
    [0x09] = {S_D, HOST_N},                  /* CMEQ with 0 */
    [0x0a] = {S_D, HOST_N},                  /* CMLT with 0 */
    [0x0b] = {S_D, HOST_N},                  /* ABS */
    [0x0c] = {S_F1, HOST_N, HOST_FP},        /* FCMGT with 0 */
    [0x0d] = {S_F1, HOST_N, HOST_FP},        /* FCMEQ with 0 */
    [0x0e] = {S_F1, HOST_N, HOST_FP},        /* FCMLT with 0 */
    [0x14] = {S_BHS, HOST_N},                /* SQXTN */
    [0x1a] = {S_F01, HOST_N, HOST_FP},       /* FCVTNS, FCVTPS */
    [0x1b] = {S_F01, HOST_N, HOST_FP},       /* FCVTMS, FCVTZS */
    [0x1c] = {S_F0, HOST_N, HOST_FP},        /* FCVTAS */
    [0x1d] = {S_F01, HOST_N, HOST_FP},       /* SCVTF, FRECPE */
    [0x1f] = {S_F1, HOST_N, HOST_FP},        /* FRECPX */
    [U5(0x03)] = {S_BHSD, HOST_DN},          /* USQADD */
    [U5(0x07)] = {S_BHSD, HOST_N},           /* SQNEG */
    [U5(0x08)] = {S_D, HOST_N},              /* CMGE with 0 */
    [U5(0x09)] = {S_D, HOST_N},              /* CMLE with 0 */
    [U5(0x0b)] = {S_D, HOST_N},              /* NEG */
    [U5(0x0c)] = {S_F1, HOST_N, HOST_FP},    /* FCMGE with 0 */
    [U5(0x0d)] = {S_F1, HOST_N, HOST_FP},    /* FCMLE with 0 */
    [U5(0x12)] = {S_BHS, HOST_N},            /* SQXTUN */
    [U5(0x14)] = {S_BHS, HOST_N},            /* UQXTN */
    [U5(0x16)] = {0x08, HOST_N, HOST_FP},    /* FCVTXN */
    [U5(0x1a)] = {S_F01, HOST_N, HOST_FP},   /* FCVTNU, FCVTPU */
    [U5(0x1b)] = {S_F01, HOST_N, HOST_FP},   /* FCVTMU, FCVTZU */
    [U5(0x1c)] = {S_F0, HOST_N, HOST_FP},    /* FCVTAU */
    [U5(0x1d)] = {S_F01, HOST_N, HOST_FP},   /* UCVTF, FRSQRTE */
};

static const HostInsn host_two_misc_fp16[64] = {
    [0x0c] = {V_H1, HOST_N, HOST_FP},        /* FCMGT with 0 */
    [0x0d] = {V_H1, HOST_N, HOST_FP},        /* FCMEQ with 0 */
    [0x0e] = {V_H1, HOST_N, HOST_FP},        /* FCMLT with 0 */
    [0x0f] = {V_H1, HOST_N},                 /* FABS */
    [0x18] = {V_H01, HOST_N, HOST_FP},       /* FRINTN, FRINTP */
    [0x19] = {V_H01, HOST_N, HOST_FP},       /* FRINTM, FRINTZ */
    [0x1a] = {V_H01, HOST_N, HOST_FP},       /* FCVTNS, FCVTPS */
    [0x1b] = {V_H01, HOST_N, HOST_FP},       /* FCVTMS, FCVTZS */
    [0x1c] = {V_H0, HOST_N, HOST_FP},        /* FCVTAS */
    [0x1d] = {V_H01, HOST_N, HOST_FP},       /* SCVTF, FRECPE */
    [U5(0x0c)] = {V_H1, HOST_N, HOST_FP},    /* FCMGE with 0 */
    [U5(0x0d)] = {V_H1, HOST_N, HOST_FP},    /* FCMLE with 0 */
    [U5(0x0f)] = {V_H1, HOST_N},             /* FNEG */
    [U5(0x18)] = {V_H0, HOST_N, HOST_FP},    /* FRINTA */
    [U5(0x19)] = {V_H01, HOST_N, HOST_FP},   /* FRINTX, FRINTI */
    [U5(0x1a)] = {V_H01, HOST_N, HOST_FP},   /* FCVTNU, FCVTPU */
    [U5(0x1b)] = {V_H01, HOST_N, HOST_FP},   /* FCVTMU, FCVTZU */
    [U5(0x1c)] = {V_H0, HOST_N, HOST_FP},    /* FCVTAU */
    [U5(0x1d)] = {V_H01, HOST_N, HOST_FP},   /* UCVTF, FRSQRTE */
    [U5(0x1f)] = {V_H1, HOST_N, HOST_FP},    /* FSQRT */
};

static const HostInsn host_scalar_two_misc_fp16[64] = {
    [0x0c] = {S_H1, HOST_N, HOST_FP},        /* FCMGT with 0 */
    [0x0d] = {S_H1, HOST_N, HOST_FP},        /* FCMEQ with 0 */
    [0x0e] = {S_H1, HOST_N, HOST_FP},        /* FCMLT with 0 */
    [0x1a] = {S_H01, HOST_N, HOST_FP},       /* FCVTNS, FCVTPS */
    [0x1b] = {S_H01, HOST_N, HOST_FP},       /* FCVTMS, FCVTZS */
    [0x1c] = {S_H0, HOST_N, HOST_FP},        /* FCVTAS */
    [0x1d] = {S_H01, HOST_N, HOST_FP},       /* SCVTF, FRECPE */
    [0x1f] = {S_H1, HOST_N, HOST_FP},        /* FRECPX */
    [U5(0x0c)] = {S_H1, HOST_N, HOST_FP},    /* FCMGE with 0 */
    [U5(0x0d)] = {S_H1, HOST_N, HOST_FP},    /* FCMLE with 0 */
    [U5(0x1a)] = {S_H01, HOST_N, HOST_FP},   /* FCVTNU, FCVTPU */
    [U5(0x1b)] = {S_H01, HOST_N, HOST_FP},   /* FCVTMU, FCVTZU */
    [U5(0x1c)] = {S_H0, HOST_N, HOST_FP},    /* FCVTAU */
    [U5(0x1d)] = {S_H01, HOST_N, HOST_FP},   /* UCVTF, FRSQRTE */
};

static const HostInsn host_across[64] = {
    [0x03] = {0x2f, HOST_N},                 /* SADDLV */
    [0x0a] = {0x2f, HOST_N},                 /* SMAXV */
    [0x0c] = {0x33, HOST_N, HOST_FP, HOST_FP16}, /* FMAXNMV, FMINNMV of 16 bits */
    [0x0f] = {0x33, HOST_N, HOST_FP, HOST_FP16}, /* FMAXV, FMINV of 16 bits */
    [0x1a] = {0x2f, HOST_N},                 /* SMINV */
    [0x1b] = {0x2f, HOST_N},                 /* ADDV */
    [U5(0x03)] = {0x2f, HOST_N},             /* UADDLV */
    [U5(0x0a)] = {0x2f, HOST_N},             /* UMAXV */
    [U5(0x0c)] = {0x22, HOST_N, HOST_FP},    /* FMAXNMV, FMINNMV */
    [U5(0x0f)] = {0x22, HOST_N, HOST_FP},    /* FMAXV, FMINV */
    [U5(0x1a)] = {0x2f, HOST_N},             /* UMINV */
};

static const HostInsn host_scalar_pairwise[64] = {
    [0x0c] = {0x22, HOST_N, HOST_FP, HOST_FP16}, /* FMAXNMP, FMINNMP of 16 bits */
    [0x0d] = {0x02, HOST_N, HOST_FP, HOST_FP16}, /* FADDP of 16 bits */
    [0x0f] = {0x22, HOST_N, HOST_FP, HOST_FP16}, /* FMAXP, FMINP of 16 bits */
    [0x1b] = {S_D, HOST_N},                  /* ADDP */
    [U5(0x0c)] = {S_F01, HOST_N, HOST_FP},   /* FMAXNMP, FMINNMP */
    [U5(0x0d)] = {S_F0, HOST_N, HOST_FP},    /* FADDP */
    [U5(0x0f)] = {S_F01, HOST_N, HOST_FP},   /* FMAXP, FMINP */
};

/* By the bit for a scalar: the element for all, for which QEMU calls nothing, is here for the scalar only */
static const HostInsn host_dup[1] = {{S_BHSD, HOST_N}};
static const HostInsn host_ins[1] = {{S_BHSD, HOST_DN}};

/* The sizes 0, 2 and 3 of floating point are 16, 32 and 64 bits here */
#define E_F 0xb3
#define E_SF 0xa2

static const HostInsn host_by_element[32] = {
    [0x0] = {V_S, HOST_DNM, HOST_FP | HOST_LOW, HOST_FHM}, /* FMLAL */
    [0x1] = {E_F, HOST_DNM, HOST_FP},        /* FMLA */
    [0x2] = {V_HS, HOST_DNM},                /* SMLAL */
    [0x3] = {V_HS, HOST_DNM},                /* SQDMLAL */
    [0x4] = {V_S, HOST_DNM, HOST_FP | HOST_LOW, HOST_FHM}, /* FMLSL */
    [0x5] = {E_F, HOST_DNM, HOST_FP},        /* FMLS */
    [0x6] = {V_HS, HOST_DNM},                /* SMLSL */
    [0x7] = {V_HS, HOST_DNM},                /* SQDMLSL */
    [0x8] = {V_HS, HOST_NM},                 /* MUL */
    [0x9] = {E_F, HOST_NM, HOST_FP},         /* FMUL */
    [0xa] = {V_HS, HOST_NM},                 /* SMULL */
    [0xb] = {V_HS, HOST_NM},                 /* SQDMULL */
    [0xc] = {V_HS, HOST_NM},                 /* SQDMULH */
    [0xd] = {V_HS, HOST_NM},                 /* SQRDMULH */
    [0xe] = {V_S, HOST_DNM, 0, HOST_DP},     /* SDOT */
    [U4(0x0)] = {V_HS, HOST_DNM},            /* MLA */
    [U4(0x2)] = {V_HS, HOST_DNM},            /* UMLAL */
    [U4(0x4)] = {V_HS, HOST_DNM},            /* MLS */
    [U4(0x6)] = {V_HS, HOST_DNM},            /* UMLSL */
    [U4(0x8)] = {V_S, HOST_DNM, HOST_FP | HOST_LOW, HOST_FHM}, /* FMLAL2 */
    [U4(0x9)] = {E_F, HOST_NM, HOST_FP},     /* FMULX */
    [U4(0xa)] = {V_HS, HOST_NM},             /* UMULL */
    [U4(0xc)] = {V_S, HOST_DNM, HOST_FP | HOST_LOW, HOST_FHM}, /* FMLSL2 */
    [U4(0xd)] = {V_HS, HOST_DNM, 0, HOST_RDM}, /* SQRDMLAH */
    [U4(0xe)] = {V_S, HOST_DNM, 0, HOST_DP}, /* UDOT */
    [U4(0xf)] = {V_HS, HOST_DNM, 0, HOST_RDM}, /* SQRDMLSH */
};

static const HostInsn host_scalar_by_element[32] = {
    [0x1] = {E_SF, HOST_DNM, HOST_FP},       /* FMLA */
    [0x3] = {S_HS, HOST_DNM},                /* SQDMLAL */
    [0x5] = {E_SF, HOST_DNM, HOST_FP},       /* FMLS */
    [0x7] = {S_HS, HOST_DNM},                /* SQDMLSL */
    [0x9] = {E_SF, HOST_NM, HOST_FP},        /* FMUL */
    [0xb] = {S_HS, HOST_NM},                 /* SQDMULL */
    [0xc] = {S_HS, HOST_NM},                 /* SQDMULH */
    [0xd] = {S_HS, HOST_NM},                 /* SQRDMULH */
    [U4(0x9)] = {E_SF, HOST_NM, HOST_FP},    /* FMULX */
    [U4(0xd)] = {S_HS, HOST_DNM, 0, HOST_RDM}, /* SQRDMLAH */
    [U4(0xf)] = {S_HS, HOST_DNM, 0, HOST_RDM}, /* SQRDMLSH */
};

static const HostInsn host_shift_imm[64] = {
    [0x00] = {V_BHSD, HOST_N},               /* SSHR */
    [0x02] = {V_BHSD, HOST_DN},              /* SSRA */
    [0x04] = {V_BHSD, HOST_N},               /* SRSHR */
    [0x06] = {V_BHSD, HOST_DN},              /* SRSRA */
    [0x0a] = {V_BHSD, HOST_N},               /* SHL */
    [0x0e] = {V_BHSD, HOST_N},               /* SQSHL */
    [0x10] = {V_BHS, HOST_N_2},              /* SHRN */
    [0x11] = {V_BHS, HOST_N_2},              /* RSHRN */
    [0x12] = {V_BHS, HOST_N_2},              /* SQSHRN */
    [0x13] = {V_BHS, HOST_N_2},              /* SQRSHRN */
    [0x14] = {V_BHS, HOST_N},                /* SSHLL */
    [0x1c] = {0xbc, HOST_N, HOST_FP},        /* SCVTF */
    [0x1f] = {0xbc, HOST_N, HOST_FP},        /* FCVTZS */
    [U5(0x00)] = {V_BHSD, HOST_N},           /* USHR */
    [U5(0x02)] = {V_BHSD, HOST_DN},          /* USRA */
    [U5(0x04)] = {V_BHSD, HOST_N},           /* URSHR */
    [U5(0x06)] = {V_BHSD, HOST_DN},          /* URSRA */
    [U5(0x08)] = {V_BHSD, HOST_DN},          /* SRI */
    [U5(0x0a)] = {V_BHSD, HOST_DN},          /* SLI */
    [U5(0x0c)] = {V_BHSD, HOST_N},           /* SQSHLU */
    [U5(0x0e)] = {V_BHSD, HOST_N},           /* UQSHL */
    [U5(0x10)] = {V_BHS, HOST_N_2},          /* SQSHRUN */
    [U5(0x11)] = {V_BHS, HOST_N_2},          /* SQRSHRUN */
    [U5(0x12)] = {V_BHS, HOST_N_2},          /* UQSHRN */
    [U5(0x13)] = {V_BHS, HOST_N_2},          /* UQRSHRN */
    [U5(0x14)] = {V_BHS, HOST_N},            /* USHLL */
    [U5(0x1c)] = {0xbc, HOST_N, HOST_FP},    /* UCVTF */
    [U5(0x1f)] = {0xbc, HOST_N, HOST_FP},    /* FCVTZU */
};

static const HostInsn host_scalar_shift_imm[64] = {
    [0x00] = {S_D, HOST_N},                  /* SSHR */
    [0x02] = {S_D, HOST_DN},                 /* SSRA */
    [0x04] = {S_D, HOST_N},                  /* SRSHR */
    [0x06] = {S_D, HOST_DN},                 /* SRSRA */
    [0x0a] = {S_D, HOST_N},                  /* SHL */
    [0x0e] = {S_BHSD, HOST_N},               /* SQSHL */
    [0x12] = {S_BHS, HOST_N},                /* SQSHRN */
    [0x13] = {S_BHS, HOST_N},                /* SQRSHRN */
    [0x1c] = {S_HSD, HOST_N, HOST_FP},       /* SCVTF */
    [0x1f] = {S_HSD, HOST_N, HOST_FP},       /* FCVTZS */
    [U5(0x00)] = {S_D, HOST_N},              /* USHR */
    [U5(0x02)] = {S_D, HOST_DN},             /* USRA */
    [U5(0x04)] = {S_D, HOST_N},              /* URSHR */
    [U5(0x06)] = {S_D, HOST_DN},             /* URSRA */
    [U5(0x08)] = {S_D, HOST_DN},             /* SRI */
    [U5(0x0a)] = {S_D, HOST_DN},             /* SLI */
    [U5(0x0c)] = {S_BHSD, HOST_N},           /* SQSHLU */
    [U5(0x0e)] = {S_BHSD, HOST_N},           /* UQSHL */
    [U5(0x10)] = {S_BHS, HOST_N},            /* SQSHRUN */
    [U5(0x11)] = {S_BHS, HOST_N},            /* SQRSHRUN */
    [U5(0x12)] = {S_BHS, HOST_N},            /* UQSHRN */
    [U5(0x13)] = {S_BHS, HOST_N},            /* UQRSHRN */
    [U5(0x1c)] = {S_HSD, HOST_N, HOST_FP},   /* UCVTF */
    [U5(0x1f)] = {S_HSD, HOST_N, HOST_FP},   /* FCVTZU */
};

/* Those with one register for the table */
static const HostInsn host_table[2] = {
    {V_B, HOST_NM},                          /* TBL */
    {V_B, HOST_DNM},                         /* TBX */
};

static const HostInsn host_zip[8] = {
    [1] = {V_BHSD, HOST_NM},                 /* UZP1 */
    [2] = {V_BHSD, HOST_NM},                 /* TRN1 */
    [3] = {V_BHSD, HOST_NM},                 /* ZIP1 */
    [5] = {V_BHSD, HOST_NM},                 /* UZP2 */
    [6] = {V_BHSD, HOST_NM},                 /* TRN2 */
    [7] = {V_BHSD, HOST_NM},                 /* ZIP2 */
};

/* By bit 14, which is the highest one of the index */
static const HostInsn host_ext[2] = {{V_B, HOST_NM}, {0x02, HOST_NM}};

static const HostInsn host_aes[4] = {
    {0x02, HOST_DN, 0, HOST_AES},            /* AESE */
    {0x02, HOST_DN, 0, HOST_AES},            /* AESD */
    {0x02, HOST_N, 0, HOST_AES},             /* AESMC */
    {0x02, HOST_N, 0, HOST_AES},             /* AESIMC */
};

static const HostInsn host_three_sha[8] = {
    {0x02, HOST_DNM, 0, HOST_SHA1},          /* SHA1C */
    {0x02, HOST_DNM, 0, HOST_SHA1},          /* SHA1P */
    {0x02, HOST_DNM, 0, HOST_SHA1},          /* SHA1M */
    {0x02, HOST_DNM, 0, HOST_SHA1},          /* SHA1SU0 */
    {0x02, HOST_DNM, 0, HOST_SHA256},        /* SHA256H */
    {0x02, HOST_DNM, 0, HOST_SHA256},        /* SHA256H2 */
    {0x02, HOST_DNM, 0, HOST_SHA256},        /* SHA256SU1 */
};

static const HostInsn host_two_sha[4] = {
    {0x02, HOST_N, 0, HOST_SHA1},            /* SHA1H */
    {0x02, HOST_DN, 0, HOST_SHA1},           /* SHA1SU1 */
    {0x02, HOST_DN, 0, HOST_SHA256},         /* SHA256SU0 */
};

static const HostInsn host_three_sha512[4] = {
    {0x08, HOST_DNM, 0, HOST_SHA512},        /* SHA512H */
    {0x08, HOST_DNM, 0, HOST_SHA512},        /* SHA512H2 */
    {0x08, HOST_DNM, 0, HOST_SHA512},        /* SHA512SU1 */
    {0x08, HOST_NM, 0, HOST_SHA3},           /* RAX1 */
};

static const HostInsn host_sha512su0[1] = {{0x80, HOST_DN, 0, HOST_SHA512}};
static const HostInsn host_eor3_bcax[1] = {{0x02, HOST_NMA, 0, HOST_SHA3}};
static const HostInsn host_xar[1] = {{0x20, HOST_NM, 0, HOST_SHA3}};

static const HostInsn host_fp_one[64] = {
    [0x00] = {F_SDH, HOST_N},                /* FMOV */
    [0x01] = {F_SDH, HOST_N},                /* FABS */
    [0x02] = {F_SDH, HOST_N},                /* FNEG */
    [0x03] = {F_SDH, HOST_N, HOST_FP},       /* FSQRT */
    [0x04] = {F_D | F_H, HOST_N, HOST_FP | HOST_HALF}, /* FCVT to 32 bits */
    [0x05] = {F_S | F_H, HOST_N, HOST_FP | HOST_HALF}, /* FCVT to 64 bits */
    [0x07] = {F_S | F_D, HOST_N, HOST_FP},   /* FCVT to 16 bits */
    [0x08] = {F_SDH, HOST_N, HOST_FP},       /* FRINTN */
    [0x09] = {F_SDH, HOST_N, HOST_FP},       /* FRINTP */
    [0x0a] = {F_SDH, HOST_N, HOST_FP},       /* FRINTM */
    [0x0b] = {F_SDH, HOST_N, HOST_FP},       /* FRINTZ */
    [0x0c] = {F_SDH, HOST_N, HOST_FP},       /* FRINTA */
    [0x0e] = {F_SDH, HOST_N, HOST_FP},       /* FRINTX */
    [0x0f] = {F_SDH, HOST_N, HOST_FP},       /* FRINTI */
};

static const HostInsn host_fp_two[16] = {
    {F_SDH, HOST_NM, HOST_FP},               /* FMUL */
    {F_SDH, HOST_NM, HOST_FP},               /* FDIV */
    {F_SDH, HOST_NM, HOST_FP},               /* FADD */
    {F_SDH, HOST_NM, HOST_FP},               /* FSUB */
    {F_SDH, HOST_NM, HOST_FP},               /* FMAX */
    {F_SDH, HOST_NM, HOST_FP},               /* FMIN */
    {F_SDH, HOST_NM, HOST_FP},               /* FMAXNM */
    {F_SDH, HOST_NM, HOST_FP},               /* FMINNM */
    {F_SDH, HOST_NM, HOST_FP},               /* FNMUL */
};

static const HostInsn host_fp_three[1] = {{F_SDH, HOST_NMA, HOST_FP}}; /* FMADD, FMSUB, FNMADD, FNMSUB */

static const HostInsn host_fp_int[32] = {
    [0x00] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTNS */
    [0x01] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTNU */
    [0x02] = {F_SDH, HOST_FROM_R, HOST_FP},  /* SCVTF */
    [0x03] = {F_SDH, HOST_FROM_R, HOST_FP},  /* UCVTF */
    [0x04] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTAS */
    [0x05] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTAU */
    [0x08] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTPS */
    [0x09] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTPU */
    [0x10] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTMS */
    [0x11] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTMU */
    [0x18] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTZS */
    [0x19] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTZU */
};

static const HostInsn host_fp_fixed[32] = {
    [0x02] = {F_SDH, HOST_FROM_R, HOST_FP},  /* SCVTF */
    [0x03] = {F_SDH, HOST_FROM_R, HOST_FP},  /* UCVTF */
    [0x18] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTZS */
    [0x19] = {F_SDH, HOST_TO_R, HOST_FP},    /* FCVTZU */
};

/* An instruction belongs to the first one that matches */
static const HostGroup host_groups[] = {
    {0x1e200800, 0xff200c00, host_fp_two, 12, 4, .half = F_H},
    {0x1f000000, 0xff000000, host_fp_three, .half = F_H},
    {0x1e204000, 0xff207c00, host_fp_one, 15, 6, .half = F_H, .only_fp = true},
    {0x1e200000, 0x7f20fc00, host_fp_int, 16, 5, .half = F_H},
    {0x2e201c00, 0xbfe0fc00, host_eor},
    {0x0e200400, 0x9f200400, host_three_same, 11, 5, true},
    {0x5e200400, 0xdf200400, host_scalar_three_same, 11, 5, true},
    {0x0e000800, 0xbf208c00, host_zip, 12, 3},
    {0x0f000400, 0x9f800400, host_shift_imm, 11, 5, true, HOST_IMMH, 0x0c},
    {0x5f000400, 0xdf800400, host_scalar_shift_imm, 11, 5, true, HOST_IMMH, 0x08},
    {0x0e200800, 0x9f3e0c00, host_two_misc, 12, 5, true},
    {0x5e200800, 0xdf3e0c00, host_scalar_two_misc, 12, 5, true},
    {0x0ee0e000, 0xbfe0fc00, host_pmull},
    {0x0e200000, 0x9f200c00, host_three_diff, 12, 4, true},
    {0x5e200000, 0xdf200c00, host_scalar_three_diff, 12, 4, true},
    {0x0e300800, 0x9f3e0c00, host_across, 12, 5, true},
    {0x5e300800, 0xdf3e0c00, host_scalar_pairwise, 12, 5, true},
    {0x0f000000, 0x9f000400, host_by_element, 12, 4, true, .half = 0x03},
    {0x5f000000, 0xdf000400, host_scalar_by_element, 12, 4, true, .half = 0x03},
    {0x2e000000, 0xbfe08400, host_ext, 14, 1},
    {0x0e000000, 0xbfe0ec00, host_table, 12, 1},
    {0x4e284800, 0xffffcc00, host_aes, 12, 2},
    {0x5e000000, 0xffe08c00, host_three_sha, 12, 3},
    {0x5e280800, 0xffffcc00, host_two_sha, 12, 2},
    {0xce608000, 0xffe0f000, host_three_sha512, 10, 2},
    {0xcec08000, 0xfffffc00, host_sha512su0},
    {0xce000000, 0xffc08000, host_eor3_bcax},
    {0xce800000, 0xffe00000, host_xar},
    {0x5e000400, 0xffe0fc00, host_dup, .size = HOST_IMM5},
    {0x6e000400, 0xffe08400, host_ins, .size = HOST_IMM5},
    {0x1e000000, 0x7f200000, host_fp_fixed, 16, 5, .half = F_H},
    {0x0e400400, 0x9f60c400, host_three_same_fp16, 11, 3, true, .half = V_H01},
    {0x5e400400, 0xdf60c400, host_scalar_three_same_fp16, 11, 3, true, .half = V_H01},
    {0x0e780800, 0x9f7e0c00, host_two_misc_fp16, 12, 5, true, .half = V_H01, .only_fp = true},
    {0x5e780800, 0xdf7e0c00, host_scalar_two_misc_fp16, 12, 5, true, .half = V_H01},
    {0x0e008400, 0x9f208400, host_three_same_extra, 11, 4, true, .half = 0x0c},
    {0x5e008400, 0xdf208400, host_scalar_three_same_extra, 11, 4, true},
};

static bool has_host_feature(DisasContext *s, uint32_t feature)
{
    bool guest;

    switch (feature) {
    case 0:
        return true;
    case HOST_AES:
        guest = dc_isar_feature(aa64_aes, s);
        break;
    case HOST_PMULL:
        guest = dc_isar_feature(aa64_pmull, s);
        break;
    case HOST_SHA1:
        guest = dc_isar_feature(aa64_sha1, s);
        break;
    case HOST_SHA256:
        guest = dc_isar_feature(aa64_sha256, s);
        break;
    case HOST_SHA512:
        guest = dc_isar_feature(aa64_sha512, s);
        break;
    case HOST_SHA3:
        guest = dc_isar_feature(aa64_sha3, s);
        break;
    case HOST_FP16:
        guest = dc_isar_feature(aa64_fp16, s);
        break;
    case HOST_RDM:
        guest = dc_isar_feature(aa64_rdm, s);
        break;
    case HOST_DP:
        guest = dc_isar_feature(aa64_dp, s);
        break;
    case HOST_FHM:
        guest = dc_isar_feature(aa64_fhm, s);
        break;
    case HOST_FCMA:
        guest = dc_isar_feature(aa64_fcma, s);
        break;
    default:
        g_assert_not_reached();
    }
    return guest && host_has(feature);
}

/* The instructions that only move, which have their size elsewhere or none */
static HostKind find_host_move(DisasContext *s, uint32_t insn)
{
    bool q = extract32(insn, 30, 1);
    int size, type = extract32(insn, 22, 2);

    if ((insn & 0x9ff80400) == 0x0f000400) {
        /* MOVI, MVNI, ORR, BIC and FMOV with an immediate */
        int cmode = extract32(insn, 12, 4);
        bool op = extract32(insn, 29, 1);

        if (extract32(insn, 11, 1)) {
            return cmode == 15 && !op && has_host_feature(s, HOST_FP16) ? HOST_D : HOST_NONE;
        }
        if (cmode == 15 && op && !q) {
            return HOST_NONE;
        }
        return cmode < 12 && (cmode & 1) ? HOST_DD : HOST_D;
    }

    if ((insn & 0xff201fe0) == 0x1e201000 || (insn & 0xff200c00) == 0x1e200c00) {
        /* FMOV with an immediate, FCSEL */
        if (type == 2 || (type == 3 && !has_host_feature(s, HOST_FP16))) {
            return HOST_NONE;
        }
        return extract32(insn, 10, 2) ? HOST_CSEL : HOST_D;
    }

    if ((insn & 0xbfe08c00) == 0x0e000000) {
        return extract32(insn, 13, 2) ? HOST_TABLE : HOST_NONE;
    }

    if ((insn & 0x9fe08400) == 0x0e000400 && extract32(insn, 16, 4)) {
        size = ctz32(extract32(insn, 16, 4));
        switch (extract32(insn, 11, 4) << 2 | extract32(insn, 29, 2)) {
        case 1 << 2 | 0: /* DUP */
        case 1 << 2 | 2:
            return size == 3 && !q ? HOST_NONE : HOST_FROM_R;
        case 3 << 2 | 2: /* INS */
            return HOST_DR;
        case 5 << 2 | 0: /* SMOV */
            return size <= 1 ? HOST_TO_R : HOST_NONE;
        case 5 << 2 | 2:
            return size <= 2 ? HOST_TO_R : HOST_NONE;
        case 7 << 2 | 0: /* UMOV */
            return size <= 2 ? HOST_TO_R : HOST_NONE;
        case 7 << 2 | 2:
            return size == 3 ? HOST_TO_R : HOST_NONE;
        default:
            return HOST_NONE;
        }
    }

    switch (insn & 0xfffffc00) {
    case 0x1ee60000: /* FMOV between a general register and the lowest element */
    case 0x9ee60000:
        return has_host_feature(s, HOST_FP16) ? HOST_TO_R : HOST_NONE;
    case 0x1ee70000:
    case 0x9ee70000:
        return has_host_feature(s, HOST_FP16) ? HOST_FROM_R : HOST_NONE;
    case 0x1e260000:
    case 0x9e660000:
    case 0x9eae0000: /* or the upper half */
        return HOST_TO_R;
    case 0x1e270000:
    case 0x9e670000:
        return HOST_FROM_R;
    case 0x9eaf0000:
        return HOST_DR;
    default:
        return HOST_NONE;
    }
}

/* Returns NULL for what QEMU has to translate. The kind is the one for this Q. */
static const HostInsn *find_host_calculation(DisasContext *s, uint32_t insn, HostKind *kind, bool *low)
{
    const HostGroup *group = NULL;
    const HostInsn *found;
    unsigned index = 0, size;
    uint8_t size_q;
    bool by_element;

    for (int i = 0; i < ARRAY_SIZE(host_groups); i++) {
        if ((insn & host_groups[i].mask) == host_groups[i].value) {
            group = &host_groups[i];
            break;
        }
    }
    if (group == NULL) {
        return NULL;
    }
    if (group->bits) {
        index = extract32(insn, group->shift, group->bits);
    }
    if (group->has_u) {
        index |= extract32(insn, 29, 1) << group->bits;
    }
    found = &group->insns[index];

    switch (group->size) {
    case HOST_IMMH:
        size = extract32(insn, 19, 4);
        if (size == 0) {
            return NULL; /* an immediate, not a shift */
        }
        size = 31 - clz32(size);
        break;
    case HOST_IMM5:
        size = extract32(insn, 16, 4);
        if (size == 0) {
            return NULL;
        }
        size = ctz32(size);
        break;
    default:
        size = extract32(insn, 22, 2);
        break;
    }
    size_q = 1 << (size << 1 | extract32(insn, 30, 1));
    if (!(found->sizes & size_q)) {
        return NULL;
    }
    if ((found->flags & HOST_FP) && s->fpcr) {
        return NULL;
    }
    if (!has_host_feature(s, found->feature)) {
        return NULL;
    }
    if ((group->half & size_q) && (group->only_fp || (found->flags & HOST_FP)) && !(found->flags & HOST_HALF) &&
            !has_host_feature(s, HOST_FP16)) {
        return NULL;
    }

    by_element = group->insns == host_by_element || group->insns == host_scalar_by_element;
    if (by_element && size == 3 && extract32(insn, 21, 1)) {
        return NULL; /* there is no such element */
    }
    if (group->insns == host_fp_fixed && !extract32(insn, 31, 1) && !extract32(insn, 15, 1)) {
        return NULL; /* more bits than the register has */
    }
    *low = by_element && (size <= 1 || (found->flags & HOST_LOW));

    *kind = found->kind;
    if (*kind == HOST_N_2) {
        *kind = extract32(insn, 30, 1) ? HOST_DN : HOST_N;
    } else if (*kind == HOST_NM_2) {
        *kind = extract32(insn, 30, 1) ? HOST_DNM : HOST_NM;
    }
    return found;
}

/* Emits an operation of TCG with these arguments and the instruction. Its fields for registers have to be 0. */
static TCGOp *gen_host_op(TCGContext *tcg_ctx, TCGOpcode opcode, uint32_t insn, int count, const TCGArg *args)
{
    TCGOp *op = tcg_emit_op(tcg_ctx, opcode);

    TCGOP_VECL(op) = TCG_TYPE_V128 - TCG_TYPE_V64;
    TCGOP_VECE(op) = 0;
    for (int i = 0; i < count; i++) {
        op->args[i] = args[i];
    }
    op->args[count] = insn;
    return op;
}

static void forget_host_reg(DisasContext *s, int reg)
{
    if (extract32(s->host_regs_valid, reg, 1)) {
        tcg_temp_free_vec(s->uc->tcg_ctx, s->host_regs[reg]);
        s->host_regs_valid &= ~(1u << reg);
    }
}

static void forget_host_regs(DisasContext *s)
{
    for (int i = 0; i < 32; i++) {
        forget_host_reg(s, i);
    }
}

/*
 * The value of a vector register stays in a temporary for the next instructions, next to the one in CPUARMState, which
 * is always up to date. This forgets those that the operations since the last one of this file have changed or ended: a
 * temporary does not outlive a basic block, and over a call it would have to be saved once more.
 */
static void check_host_regs(DisasContext *s)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;
    TCGOp *op;

    if (s->host_regs_valid == 0) {
        return;
    }
    for (op = QTAILQ_NEXT(s->host_regs_op, link); op != NULL; op = QTAILQ_NEXT(op, link)) {
        intptr_t reg;

        switch (op->opc) {
        case INDEX_op_st8_i32:
        case INDEX_op_st16_i32:
        case INDEX_op_st_i32:
        case INDEX_op_st8_i64:
        case INDEX_op_st16_i64:
        case INDEX_op_st32_i64:
        case INDEX_op_st_i64:
        case INDEX_op_st_vec:
            if (op->args[1] != tcgv_ptr_arg(tcg_ctx, tcg_ctx->cpu_env)) {
                forget_host_regs(s);
                break;
            }
            reg = (intptr_t)op->args[2] - (intptr_t)offsetof(CPUARMState, vfp.zregs);
            if (reg >= 0 && reg < 32 * sizeof(ARMVectorReg)) {
                forget_host_reg(s, reg / sizeof(ARMVectorReg));
            }
            break;
        default:
            if (tcg_ctx->tcg_op_defs[op->opc].flags & (TCG_OPF_BB_END | TCG_OPF_CALL_CLOBBER)) {
                forget_host_regs(s);
            }
            break;
        }
    }
    s->host_regs_op = tcg_last_op(tcg_ctx);
}

/* From now on reg has this value */
static void keep_host_reg(DisasContext *s, int reg, TCGv_vec value)
{
    forget_host_reg(s, reg);
    s->host_regs[reg] = value;
    s->host_regs_valid |= 1u << reg;
    s->host_regs_op = tcg_last_op(s->uc->tcg_ctx);
}

/* The caller has to call check_host_regs before, and does not free the result */
static TCGv_vec read_host_reg(DisasContext *s, int reg)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;

    if (!extract32(s->host_regs_valid, reg, 1)) {
        TCGv_vec value = tcg_temp_new_vec(tcg_ctx, TCG_TYPE_V128);

        tcg_gen_ld_vec(tcg_ctx, value, tcg_ctx->cpu_env, vec_full_reg_offset(s, reg));
        keep_host_reg(s, reg, value);
    }
    return s->host_regs[reg];
}

/* This takes the temporary */
static void write_host_reg(DisasContext *s, int reg, TCGv_vec value)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;

    tcg_gen_st_vec(tcg_ctx, value, tcg_ctx->cpu_env, vec_full_reg_offset(s, reg));
    clear_vec_high(s, true, reg);
    keep_host_reg(s, reg, value);
}

/* An access of 1 << size bytes, returns false when QEMU has to translate it */
static bool gen_host_ldst(DisasContext *s, bool is_ld, int reg, TCGv_i64 addr, int size)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;
    TCGMemOpIdx oi = make_memop_idx(MO_LE | MIN(size, MO_64), get_mem_index(s)) | UC_OI_CHECK_EXIT;
    TCGv_vec value;
    TCGOp *op;

    if (s->be_data != MO_LE || tcg_uc_has_hookmem(tcg_ctx)) {
        return false;
    }
    check_host_regs(s);
    value = is_ld ? tcg_temp_new_vec(tcg_ctx, TCG_TYPE_V128) : read_host_reg(s, reg);
    op = tcg_emit_op(tcg_ctx, is_ld ? INDEX_op_aa64_qemu_ld : INDEX_op_aa64_qemu_st);
    op->args[0] = tcgv_vec_arg(tcg_ctx, value);
    op->args[1] = tcgv_i64_arg(tcg_ctx, addr);
    op->args[2] = oi;
    op->args[3] = size;
    check_host_regs(s);
    if (is_ld) {
        write_host_reg(s, reg, value);
    }
    return true;
}

/* Returns false for what QEMU has to translate */
static bool gen_host_insn(DisasContext *s, uint32_t insn)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;
    int rd = extract32(insn, 0, 5), rn = extract32(insn, 5, 5), rm = extract32(insn, 16, 5), ra = extract32(insn, 10, 5);
    HostKind kind = find_host_move(s, insn);
    uint32_t no_regs;
    bool low = false;
    DisasCompare64 c;
    TCGv_vec out;
    TCGArg args[7];
    int count;

    if (kind == HOST_NONE && !find_host_calculation(s, insn, &kind, &low)) {
        return false;
    }
    if (kind == HOST_TO_R && rd == 31) {
        return false; /* TCG has no register for the result */
    }
    if (kind == HOST_CSEL && extract32(insn, 12, 4) >= 14) {
        insn = (insn & ~0x1ffc00u) | 0x4000; /* always Vn, as FMOV */
        kind = HOST_N;
    }
    no_regs = insn & ~0x3ffu;
    if (!fp_access_check(s)) {
        return true;
    }

    check_host_regs(s);
    if (kind == HOST_TO_R) {
        args[0] = tcgv_i64_arg(tcg_ctx, cpu_reg(s, rd));
        args[1] = tcgv_vec_arg(tcg_ctx, read_host_reg(s, rn));
        gen_host_op(tcg_ctx, INDEX_op_aa64_to_r_vec, no_regs, 2, args);
        return true;
    }

#define REG(reg) tcgv_vec_arg(tcg_ctx, read_host_reg(s, reg))
    out = tcg_temp_new_vec(tcg_ctx, TCG_TYPE_V128);
    args[0] = tcgv_vec_arg(tcg_ctx, out);
    switch (kind) {
    case HOST_FROM_R:
        args[1] = tcgv_i64_arg(tcg_ctx, cpu_reg(s, rn));
        gen_host_op(tcg_ctx, INDEX_op_aa64_from_r_vec, no_regs, 2, args);
        break;
    case HOST_D:
        gen_host_op(tcg_ctx, INDEX_op_aa64_d_vec, insn & ~31u, 1, args);
        break;
    case HOST_DD:
        args[1] = REG(rd);
        gen_host_op(tcg_ctx, INDEX_op_aa64_dd_vec, insn & ~31u, 2, args);
        break;
    case HOST_DR:
        args[1] = REG(rd);
        args[2] = tcgv_i64_arg(tcg_ctx, cpu_reg(s, rn));
        gen_host_op(tcg_ctx, INDEX_op_aa64_dr_vec, no_regs, 3, args);
        break;
    case HOST_CSEL:
        a64_test_cc(tcg_ctx, &c, extract32(insn, 12, 4));
        args[1] = tcgv_i64_arg(tcg_ctx, c.value);
        args[2] = REG(rn);
        args[3] = REG(rm);
        gen_host_op(tcg_ctx, INDEX_op_aa64_fcsel_vec, insn & ~0x1ff3ffu, 4, args)->args[5] = c.cond;
        a64_free_cc(tcg_ctx, &c);
        break;
    case HOST_TABLE: {
        static const TCGOpcode opcodes[2][3] = {
            {INDEX_op_aa64_tbl2_vec, INDEX_op_aa64_tbl3_vec, INDEX_op_aa64_tbl4_vec},
            {INDEX_op_aa64_tbx2_vec, INDEX_op_aa64_tbx3_vec, INDEX_op_aa64_tbx4_vec},
        };
        bool tbx = extract32(insn, 12, 1);
        int last = extract32(insn, 13, 2);

        count = 1;
        if (tbx) {
            args[count++] = REG(rd);
        }
        for (int i = 0; i <= last; i++) {
            args[count++] = REG((rn + i) % 32);
        }
        args[count++] = REG(rm);
        gen_host_op(tcg_ctx, opcodes[tbx][last - 1], no_regs & ~0x1f0000u, count, args);
        break;
    }
    case HOST_N:
        args[1] = REG(rn);
        gen_host_op(tcg_ctx, INDEX_op_aa64_n_vec, no_regs, 2, args);
        break;
    case HOST_NM:
        args[1] = REG(rn);
        args[2] = REG(low ? rm & 15 : rm);
        gen_host_op(tcg_ctx, low ? INDEX_op_aa64_nm_low_vec : INDEX_op_aa64_nm_vec,
                    no_regs & (low ? ~0xf0000u : ~0x1f0000u), 3, args);
        break;
    case HOST_NMA:
        args[1] = REG(rn);
        args[2] = REG(rm);
        args[3] = REG(ra);
        gen_host_op(tcg_ctx, INDEX_op_aa64_nma_vec, insn & ~0x1f7fffu, 4, args);
        break;
    case HOST_DN:
        args[1] = REG(rd);
        args[2] = REG(rn);
        gen_host_op(tcg_ctx, INDEX_op_aa64_dn_vec, no_regs, 3, args);
        break;
    case HOST_DNM:
        args[1] = REG(rd);
        args[2] = REG(rn);
        args[3] = REG(low ? rm & 15 : rm);
        gen_host_op(tcg_ctx, low ? INDEX_op_aa64_dnm_low_vec : INDEX_op_aa64_dnm_vec,
                    no_regs & (low ? ~0xf0000u : ~0x1f0000u), 4, args);
        break;
    default:
        g_assert_not_reached();
    }
#undef REG
    write_host_reg(s, rd, out);
    return true;
}

/* FCMP and FCMPE, returns false when QEMU has to */
static bool gen_host_fcmp(DisasContext *s, int size, int rn, int rm, bool cmp_with_zero, bool signal_all_nans)
{
    TCGContext *tcg_ctx = s->uc->tcg_ctx;
    uint32_t insn = 0x1e202000 | cmp_with_zero << 3 | signal_all_nans << 4;
    TCGv_vec vn, vm;
    TCGv_i32 nzcv;
    TCGArg args[3];

    if (s->fpcr) {
        return false;
    }
    switch (size) {
    case MO_16:
        if (!has_host_feature(s, HOST_FP16)) {
            return false;
        }
        insn |= 3 << 22;
        break;
    case MO_32:
        break;
    default:
        insn |= 1 << 22;
        break;
    }

    check_host_regs(s);
    vn = read_host_reg(s, rn);
    vm = cmp_with_zero ? vn : read_host_reg(s, rm);
    nzcv = tcg_temp_new_i32(tcg_ctx);
    args[0] = tcgv_i32_arg(tcg_ctx, nzcv);
    args[1] = tcgv_vec_arg(tcg_ctx, vn);
    args[2] = tcgv_vec_arg(tcg_ctx, vm);
    gen_host_op(tcg_ctx, INDEX_op_aa64_fcmp_vec, insn, 3, args);

    /* Bit 31 of NF and VF counts, and ZF is 0 for Z */
    tcg_gen_mov_i32(tcg_ctx, tcg_ctx->cpu_NF, nzcv);
    tcg_gen_not_i32(tcg_ctx, tcg_ctx->cpu_ZF, nzcv);
    tcg_gen_andi_i32(tcg_ctx, tcg_ctx->cpu_ZF, tcg_ctx->cpu_ZF, 1 << 30);
    tcg_gen_extract_i32(tcg_ctx, tcg_ctx->cpu_CF, nzcv, 29, 1);
    tcg_gen_shli_i32(tcg_ctx, tcg_ctx->cpu_VF, nzcv, 3);
    tcg_temp_free_i32(tcg_ctx, nzcv);
    return true;
}
