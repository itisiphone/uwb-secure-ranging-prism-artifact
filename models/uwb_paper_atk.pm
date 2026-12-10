// ============================================================================
// Paper-Grade IEEE 802.15.4z HRP UWB Secure Ranging — Attack Model (PRISM MDP)
// Supports RQ1 (i.i.d. vs Gilbert-Elliott, M-of-K vs Consec-M vs Consistency),
// RQ2 (DW3000 Energy + SP1/SP3), and RQ3 (HASP-128 / HASP-256 Pareto & DoS).
// ============================================================================

mdp

// --- Experiment-Swept Constants (passed via -const) ---
// POLICY_ID: 0=Static_Fast, 1=Static_Strict, 2=Naive_Adaptive, 3=HASP
const int POLICY_ID;
// RULE_MODE: 0=M_of_K, 1=Consecutive_M, 2=Consecutive_M + Range Consistency
const int RULE_MODE;
// STAGE1_STS: 128 or 256 (for Strict stage)
const int STAGE1_STS;
const int K_MAX;
const int M_REQ;
const int MAX_HIGH_ROUNDS;
const int MAX_PRE_FAILS;
const double P_INIT_NLOS;
const double P_LN;
const double P_NL;

// --- Layer-1 Calibrated PHY Probabilities (from calibrated_params.json) ---
const double P_GP_FAST_LOS     = 0.03608;
const double P_GP_FAST_NLOS    = 0.08297;

// Hardened Strict Mode under power-boosted attacker (worst-case security test)
const double P_GP_S128_LOS     = 0.00183;
const double P_GP_S128_NLOS    = 0.00240;
const double P_AL_S128_LOS     = 0.35518;
const double P_AL_S128_NLOS    = 0.44210;

const double P_GP_S256_LOS     = 0.00048;
const double P_GP_S256_NLOS    = 0.00030;
const double P_AL_S256_LOS     = 0.64792;
const double P_AL_S256_NLOS    = 0.68517;

// Cross-round range consistency probability (3 / W_bs, W_bs=16 -> 0.1875; W_bs=32 -> 0.09375)
const double P_CONSIST_STR     = 0.18750;
const double P_CONSIST_FAST    = 0.09375;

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

// --- Active Mode & Parameter Selection ---
formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula p_gp_str_ch =
    (STAGE1_STS = 128) ? (ch = 0 ? P_GP_S128_LOS : P_GP_S128_NLOS)
                       : (ch = 0 ? P_GP_S256_LOS : P_GP_S256_NLOS);

formula p_al_str_ch =
    (STAGE1_STS = 128) ? (ch = 0 ? P_AL_S128_LOS : P_AL_S128_NLOS)
                       : (ch = 0 ? P_AL_S256_LOS : P_AL_S256_NLOS);

formula p_gp_raw =
    (cur_mode = 2) ? p_gp_str_ch : (ch = 0 ? P_GP_FAST_LOS : P_GP_FAST_NLOS);

formula p_consist_active =
    (cur_mode = 2) ? P_CONSIST_STR : P_CONSIST_FAST;

// Apply range consistency constraint when RULE_MODE=2 and >=1 valid round already logged
formula p_gp_eff =
    (RULE_MODE = 2 & valid_cnt >= 1 & cur_mode != 0) ? (p_gp_raw * p_consist_active) : p_gp_raw;

formula p_alarm_eff = (cur_mode = 2) ? p_al_str_ch : 0.0;

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_attack_protocol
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

    // Adaptive Attacker Non-Deterministic Actions
    [atk_inject] (phase = 1) & can_continue ->
        p_gp_eff :
            (last_mode' = cur_mode) & (last_ok' = true) & (last_alarm' = false) & (phase' = 2)
      + p_alarm_eff :
            (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = true) & (phase' = 2)
      + (1 - p_gp_eff - p_alarm_eff) :
            (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_jam] (phase = 1) & can_continue ->
        1.0 : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_silent] (phase = 1) & can_continue ->
        1.0 : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [abort_budget] (phase = 1) & !can_continue -> (phase' = 4);

    // Accounting & Gilbert-Elliott Channel Transitions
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
            & (phase' = ((POLICY_ID = 3 & last_alarm) ? 4 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) :
            (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX))
            & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt))
            & (phase' = ((POLICY_ID = 3 & last_alarm) ? 4 : 1));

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
