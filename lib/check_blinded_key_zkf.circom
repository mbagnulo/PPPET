pragma circom 2.1.0;

include "circomlib/poseidon.circom";
include "circomlib/bitify.circom";
include "circomlib/babyjub.circom";
include "circomlib/escalarmulany.circom";

template GenerateBlindedKeyZKF() {
    signal input kp_hs_id[2]; // Ax and Ay
    signal input period_number;
    signal input period_length;
    signal output Bx;
    signal output By;

    component chk = BabyCheck();
    chk.x <== kp_hs_id[0];
    chk.y <== kp_hs_id[1];

    var KEYBLIND_STRING = 1981113541257683627620;

    component H = Poseidon(5);
    H.inputs[0] <== KEYBLIND_STRING;
    H.inputs[1] <== kp_hs_id[0]; // Ax
    H.inputs[2] <== kp_hs_id[1]; // Ay
    H.inputs[3] <== period_number;
    H.inputs[4] <== period_length;

    component n2b = Num2Bits_strict();
    n2b.in <== H.out;

    component mul = EscalarMulAny(254);
    mul.e <== n2b.out;
    mul.p[0] <== kp_hs_id[0]; // Ax
    mul.p[1] <== kp_hs_id[1]; // Ay

    Bx <== mul.out[0];
    By <== mul.out[1];
}