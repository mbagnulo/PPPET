pragma circom 2.0.0;

include "lib/check_blinded_key_zkf.circom";
include "lib/check_merkle_tree.circom";
include "lib/utils.circom";

template HSDirZKF(depth){
    signal input kp_hs_id[2]; // Ax, Ay
    signal input blinded_key[2]; // Bx, By
    signal input time_period;
    signal input time_period_length;

    signal input root;
    signal input path[depth];
    signal input path_indexes[depth];

    signal input low_key_y;
    signal input high_key_y;
    signal input is_blocklist;

    // 1. Check input correctness
    // path_indexes = 0 or 1 is checked inside tree logic

    0 === is_blocklist * (1 - is_blocklist);

    // 2. Divide keys into two 128 bits limbs. Necessary for comparisons
    component split[3];
    for(var i = 0; i < 3; i++){
        split[i] = Split128();
    }

    split[0].in <== kp_hs_id[1]; // Ay
    split[1].in <== low_key_y;
    split[2].in <== high_key_y;
    
    // 3. If blocklist, verify that low_key < kp_hs_id < high_key
    component lt[2];
    lt[0] = LessThan256(); // low_key < kp_hs_id
    lt[0].a <== split[1].out; // low_key
    lt[0].b <== split[0].out; // kp_hs_id

    lt[1] = LessThan256(); // kp_hs_id < high_key
    lt[1].a <== split[0].out; // kp_hs_id
    lt[1].b <== split[2].out; // high_key

    0 === is_blocklist * (1 - lt[0].out);
    0 === is_blocklist * (1 - lt[1].out);

    // 5. Check allowlist / blocklist
    component leaf = CalculateLeafZKF();
    leaf.kp_hs_id <== kp_hs_id[1]; // Ay
    leaf.low_key <== low_key_y;
    leaf.high_key <== high_key_y;
    leaf.is_blocklist <== is_blocklist;

    component mt = CheckMerkleTree(depth);
    mt.root <== root;
    mt.leaf <== leaf.out;
    mt.path <== path;
    mt.path_indexes <== path_indexes;

    // 5. Compute blinded key and compare with public input
    // kp_hs_id === kp_base_85 is checked here
    component gen_bkey = GenerateBlindedKeyZKF();
    gen_bkey.kp_hs_id <== kp_hs_id;
    gen_bkey.period_number <== time_period;
    gen_bkey.period_length <== time_period_length;

    component feq_x = ForceEqual();
    feq_x.in[0] <== blinded_key[0];
    feq_x.in[1] <== gen_bkey.Bx;

    component feq_y = ForceEqual();
    feq_y.in[0] <== blinded_key[1];
    feq_y.in[1] <== gen_bkey.By;

}

component main {public [root, blinded_key, time_period, time_period_length, is_blocklist]} = HSDirZKF(14);
