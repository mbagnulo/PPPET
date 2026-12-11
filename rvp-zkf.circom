pragma circom 2.0.0;

include "lib/circomlib/babyjub.circom";
include "lib/generate_rendezvous_cookie.circom";
include "lib/check_merkle_tree.circom";
include "lib/utils.circom";


template RVPZKF(depth){
    signal input ks_hs_id;
    signal input root;
    signal input path[depth];
    signal input path_indexes[depth];

    signal input nonce;
    signal input time_period;
    signal input time_period_length;
    signal input rvp_id_fingerprint; // Identity fingerprint (SHA-1 of its legacy RSA identity key) of the RVP as an integer. Included in INTRODUCE1's link specifiers.
    signal input cookie[20];

    signal input low_key_y;
    signal input high_key_y;
    signal input is_blocklist;

    // 1. Check input correctness
    // path_indexes = 0 or 1 is checked inside tree logic
    component range_check = CheckRangeBytes(20);
    range_check.in <== cookie;

    component n2b = Num2Bits(160);
    n2b.in <== rvp_id_fingerprint;

    0 === is_blocklist * (1 - is_blocklist);

    // 2. Compute kp_hs_id from ks_hs_id
    component gen_pk = BabyPbk();
    gen_pk.in <== ks_hs_id;

    signal kp_hs_id_x <== gen_pk.Ax;
    signal kp_hs_id_y <== gen_pk.Ay;

    // 3. Divide keys into two 128 bits limbs.
    // Needed for comparisons, leaf calculation, etc.

    component split[3];
    for(var i = 0; i < 3; i++){
        split[i] = Split128();
    }

    split[0].in <== kp_hs_id_y;
    split[1].in <== low_key_y;
    split[2].in <== high_key_y;

    // 4. If blocklist, verify that low_key < kp_hs_id < high_key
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
    leaf.kp_hs_id <== kp_hs_id_y;
    leaf.low_key <== low_key_y;
    leaf.high_key <== high_key_y;
    leaf.is_blocklist <== is_blocklist;

    component mt = CheckMerkleTree(depth);
    mt.root <== root;
    mt.leaf <== leaf.out;
    mt.path <== path;
    mt.path_indexes <== path_indexes;
    
    // 6. Compute RENDEZVOUS_COOKIE and compare with public input
    component gen_cookie = GenRevCookie();
    gen_cookie.kp_hs_id[0] <== kp_hs_id_x;
    gen_cookie.kp_hs_id[1] <== kp_hs_id_y;
    gen_cookie.rvp_id_fingerprint <== rvp_id_fingerprint;
    gen_cookie.time_period <== time_period;
    gen_cookie.time_period_length <== time_period_length;
    gen_cookie.nonce <== nonce;

    component feq = ForceEqualArrays(20);
    feq.array1 <== cookie;
    feq.array2 <== gen_cookie.out;
}

component main {public [root, cookie, time_period, time_period_length, rvp_id_fingerprint, is_blocklist]} = RVPZKF(14);