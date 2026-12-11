// ============================================================================
// v3 Paper-Grade IEEE 802.15.4z HRP UWB Secure Ranging — Benign Model (DTMC)
// IDENTICAL Blind Policy (POLICY_ID=0..4) + Honest Benign NLoS False-Alarm Abort!
// ============================================================================

dtmc

const int POLICY_ID;
const int RULE_MODE;
const int STAGE1_STS;
const int K_MAX;
const int M_REQ;
const int MAX_HIGH_ROUNDS;
const int MAX_PRE_FAILS;
const double P_INIT_NLOS;
const double P_LN;
const double P_NL;

// --- Layer-1 v3 Calibrated Benign Drop & False-Alarm Probabilities ---
const double P_DROP_FAST_L  = 0.015075;
const double P_DROP_FAST_N  = 0.175187;

const double P_DROP_128_L   = 0.015513;
const double P_DROP_128_N   = 0.265700;
const double P_BAL_128_N    = 0.006340; // Honest benign NLoS CIR noise-floor false alarm (~0.63%)

const double P_DROP_256_L   = 0.016088;
const double P_DROP_256_N   = 0.307900;
const double P_BAL_256_N    = 0.000400; // Honest benign NLoS false alarm (~0.04%)

// --- DW3000 State-Level Energy (uJ) & Latency (us) ---
const double E_PRE_OK    = 114.12; const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27; const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98; const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40; const double E_S256_FAIL = 381.46;

const double T_PRE_OK    = 820.0;  const double T_PRE_FAIL  = 650.0;
const double T_FAST_OK   = 1918.0; const double T_FAST_FAIL = 1770.0;
const double T_S128_OK   = 2110.0; const double T_S128_FAIL = 1962.0;
const double T_S256_OK   = 2494.0; const double T_S256_FAIL = 2346.0;

formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1 | POLICY_ID = 4) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula p_drop_eff =
    (cur_mode = 2) ?
        ((STAGE1_STS = 128) ? (ch = 0 ? P_DROP_128_L : P_DROP_128_N)
                            : (ch = 0 ? P_DROP_256_L : P_DROP_256_N))
        : (ch = 0 ? P_DROP_FAST_L : P_DROP_FAST_N);

formula p_bal_eff =
    (cur_mode = 2 & ch = 1) ? (STAGE1_STS = 128 ? P_BAL_128_N : P_BAL_256_N) : 0.0;

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS) &
    (POLICY_ID != 4 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_benign_v3
    phase : [0..4] init 0;
    ch    : [0..1] init 0;
    round : [0..12] init 0;
    valid_cnt : [0..6] init 0;
    escalated : bool init false;
    high_used : [0..12] init 0;
    pre_fails : [0..12] init 0;
    last_mode : [0..2] init 0;
    last_ok   : bool init false;
    last_alarm: bool init false;

    [init_ch] (phase = 0) ->
        (1 - P_INIT_NLOS) : (ch' = 0) & (phase' = 1)
      + P_INIT_NLOS       : (ch' = 1) & (phase' = 1);

    [legit_round] (phase = 1) & can_continue ->
        (1 - p_drop_eff - p_bal_eff) : (last_mode' = cur_mode) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + p_bal_eff                    : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + p_drop_eff                   : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [abort_budget] (phase = 1) & !can_continue -> (phase' = 4);

    [acc_pre_ok] (phase = 2) & (round < K_MAX) & (last_mode = 0) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (escalated' = true) & (pre_fails' = 0) & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (escalated' = true) & (pre_fails' = 0) & (phase' = 1);

    [acc_pre_fail] (phase = 2) & (round < K_MAX) & (last_mode = 0) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (pre_fails' = min(pre_fails + 1, K_MAX)) & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (pre_fails' = min(pre_fails + 1, K_MAX)) & (phase' = 1);

    [acc_fast_ok] (phase = 2) & (round < K_MAX) & (last_mode = 1) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1));

    [acc_fast_fail] (phase = 2) & (round < K_MAX) & (last_mode = 1) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (escalated' = (POLICY_ID = 2 ? true : escalated)) & (valid_cnt' = ((POLICY_ID = 2 | reset_on_fail) ? 0 : valid_cnt)) & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (escalated' = (POLICY_ID = 2 ? true : escalated)) & (valid_cnt' = ((POLICY_ID = 2 | reset_on_fail) ? 0 : valid_cnt)) & (phase' = 1);

    [acc_str_ok] (phase = 2) & (round < K_MAX) & (last_mode = 2) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (escalated' = (POLICY_ID = 4 ? true : escalated)) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (escalated' = (POLICY_ID = 4 ? true : escalated)) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1));

    // Honest benign NLoS false-alarm abort applied identically across ALL Strict policies!
    [acc_str_fail] (phase = 2) & (round < K_MAX) & (last_mode = 2) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (pre_fails' = (POLICY_ID = 4 & !escalated ? min(pre_fails + 1, K_MAX) : pre_fails)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = (last_alarm ? 4 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (pre_fails' = (POLICY_ID = 4 & !escalated ? min(pre_fails + 1, K_MAX) : pre_fails)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = (last_alarm ? 4 : 1));

    [done_loop] (phase = 3 | phase = 4) -> true;
endmodule

label "unlock" = (phase = 3);
label "done"   = (phase = 3 | phase = 4);

rewards "energy_uj"
    [acc_pre_ok]    true : E_PRE_OK;
    [acc_pre_fail]  true : E_PRE_FAIL;
    [acc_fast_ok]   true : E_FAST_OK;
    [acc_fast_fail] true : E_FAST_FAIL;
    [acc_str_ok]    true : (STAGE1_STS = 128 ? E_S128_OK : E_S256_OK);
    [acc_str_fail]  true : (STAGE1_STS = 128 ? E_S128_FAIL : E_S256_FAIL);
endrewards

rewards "latency_us"
    [acc_pre_ok]    true : T_PRE_OK;
    [acc_pre_fail]  true : T_PRE_FAIL;
    [acc_fast_ok]   true : T_FAST_OK;
    [acc_fast_fail] true : T_FAST_FAIL;
    [acc_str_ok]    true : (STAGE1_STS = 128 ? T_S128_OK : T_S256_OK);
    [acc_str_fail]  true : (STAGE1_STS = 128 ? T_S128_FAIL : T_S256_FAIL);
endrewards
