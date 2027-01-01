/*
 * Copyright (c) 2019 Linaro
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or
 * (at your option) any later version.
 *
 * See the COPYING file in the top-level directory for details.
 *
 * Target-specific opcodes for host vector expansion.  These will be
 * emitted by tcg_expand_vec_op.  For those familiar with GCC internals,
 * consider these to be UNSPEC with names.
 */

DEF(aa64_sshl_vec, 1, 2, 0, IMPLVEC)

/*
 * Unidbg: instructions of an A64 guest, see translate-a64-host.inc.c. The last argument is the instruction, without its
 * registers. Vm is one of the lower 16 registers with low, and the output of FCMP is NZCV. FCSEL compares its first input
 * with 0, by the condition in the last argument.
 */
DEF(aa64_d_vec, 1, 0, 1, IMPLVEC)
DEF(aa64_dd_vec, 1, 1, 1, IMPLVEC)
DEF(aa64_dr_vec, 1, 2, 1, IMPLVEC)
DEF(aa64_n_vec, 1, 1, 1, IMPLVEC)
DEF(aa64_nm_vec, 1, 2, 1, IMPLVEC)
DEF(aa64_nm_low_vec, 1, 2, 1, IMPLVEC)
DEF(aa64_nma_vec, 1, 3, 1, IMPLVEC)
DEF(aa64_dn_vec, 1, 2, 1, IMPLVEC)
DEF(aa64_dnm_vec, 1, 3, 1, IMPLVEC)
DEF(aa64_dnm_low_vec, 1, 3, 1, IMPLVEC)
DEF(aa64_to_r_vec, 1, 1, 1, IMPLVEC | TCG_OPF_STATUS)
DEF(aa64_from_r_vec, 1, 1, 1, IMPLVEC)
DEF(aa64_fcmp_vec, 1, 2, 1, IMPLVEC | TCG_OPF_STATUS)
DEF(aa64_fcsel_vec, 1, 3, 2, IMPLVEC)
/* TBL and TBX, with the registers of the table one after the other */
DEF(aa64_tbl2_vec, 1, 3, 1, IMPLVEC)
DEF(aa64_tbl3_vec, 1, 4, 1, IMPLVEC)
DEF(aa64_tbl4_vec, 1, 5, 1, IMPLVEC)
DEF(aa64_tbx2_vec, 1, 4, 1, IMPLVEC)
DEF(aa64_tbx3_vec, 1, 5, 1, IMPLVEC)
DEF(aa64_tbx4_vec, 1, 6, 1, IMPLVEC)
/* As qemu_ld and qemu_st, with the size in the last argument: 4 is for 128 bits */
DEF(aa64_qemu_ld, 1, 1, 2, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS)
DEF(aa64_qemu_st, 0, 2, 2, TCG_OPF_CALL_CLOBBER | TCG_OPF_SIDE_EFFECTS)
