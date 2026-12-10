// ============================================================================
// Paper-Grade IEEE 802.15.4z HRP UWB Secure Ranging — Benign Model (PRISM DTMC)
// IDENTICAL Blind Defense Policy & Gilbert-Elliott Channel as uwb_paper_atk.pm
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

// --- Layer-1 Calibrated Legitimate Drop Probabilities (from calibrated_params.json) ---
const double P_DROP_FAST_LOS  = 0.01477;
const double P_DROP_FAST_NLOS = 0.17493;

const double P_DROP_S128_LOS  = 0.01557;
const double P_DROP_S128_NLOS = 0.26752;

const double P_DROP_S256_LOS  = 0.01648;
const double P_DROP_S256_NLOS = 0.30953;

// --- Layer-1 Calibrated DW3000 Energy (uJ) & Latency (us) ---
const double E_PRE_OK    = 114.12;
const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27;
const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98;
const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40;
const double E_S256_FAIL = 381.46;

const double T_PRE_OK    = 820.0;
const double T_PRE_FAIL  = 650.0;
const double T_FAST_OK   = 1918.0;
const double T_FAST_FAIL = 1770.0;
const double T_S128_OK   = 2110.0;
const double T_S128_FAIL = 1962.0;
const double T_S256_OK   = 2494.0;
const double T_S256_FAIL = 2346.0;

formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula p_drop_str_ch =
    (STAGE1_STS = 128) ? (ch = 0 ? P_DROP_S128_LOS : P_DROP_S128_NLOS)
                       : (ch = 0 ? P_DROP_S256_LOS : P_DROP_S256_NLOS);

formula p_drop_eff =
    (cur_mode = 2) ? p_drop_str_ch : (ch = 0 ? P_DROP_FAST_LOS : P_DROP_FAST_NLOS);

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_benign_protocol
    phase : [0..4] init 0;
    ch    : [0..1] init 0;
    round : [0..12] init 0;
    valid_cnt : [0..6] init 0;
    escalated : bool init false;
    high_used : [0..12] init 0;
    pre_fails : [0..12] init 0;
    last_mode : [0..2] init 0;
    last_ok   : bool init false;

    [init_ch] (phase = 0) ->
        (1 - P_INIT_NLOS) : (ch' = 0) & (phase' = 1)
      + P_INIT_NLOS       : (ch' = 1) & (phase' = 1);

    [legit_round] (phase = 1) & can_continue ->
        (1 - p_drop_eff) : (last_mode' = cur_mode) & (last_ok' = true)  & (phase' = 2)
      + p_drop_eff       : (last_mode' = cur_mode) & (last_ok' = false) & (phase' = 2);

    [abort_budget] (phase = 1) & !can_continue -> (phase' = 4);

    [acc_pre_ok] (phase = 2) & (round < K_MAX) & (last_mode = 0) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1) & (escalated' = true) & (pre_fails' = 0) & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (escalated' = true) & (pre_fails' = 0) & (phase' = 1);

    [acc_pre_fail] (phase = 2) & (round < K_MAX) & (last_mode = 0) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1) & (pre_fails' = min(pre_fails + 1, K_MAX)) & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (pre_fails' = min(pre_fails + 1, K_MAX)) & (phase' = 1);

    [acc_fast_ok] (phase = 2) & (round < K_MAX) & (last_mode = 1) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1) & (valid_cnt' = min(valid_cnt + 1, M_REQ))
            & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (valid_cnt' = min(valid_cnt + 1, M_REQ))
            & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1));

    [acc_fast_fail] (phase = 2) & (round < K_MAX) & (last_mode = 1) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1)
            & (escalated' = (POLICY_ID = 2 ? true : escalated))
            & (valid_cnt' = ((POLICY_ID = 2 | reset_on_fail) ? 0 : valid_cnt))
            & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1)
            & (escalated' = (POLICY_ID = 2 ? true : escalated))
            & (valid_cnt' = ((POLICY_ID = 2 | reset_on_fail) ? 0 : valid_cnt))
            & (phase' = 1);

    [acc_str_ok] (phase = 2) & (round < K_MAX) & (last_mode = 2) & last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX))
            & (valid_cnt' = min(valid_cnt + 1, M_REQ))
            & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX))
            & (valid_cnt' = min(valid_cnt + 1, M_REQ))
            & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1));

    [acc_str_fail] (phase = 2) & (round < K_MAX) & (last_mode = 2) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) :
            (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX))
            & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt))
            & (phase' = 1)
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX))
            & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt))
            & (phase' = 1);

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
