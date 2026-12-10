// ============================================================================
// PRISM 4.10.1 Native Interval MDP (mdp) — Attack Environment
// Propagates exact 95% Clopper-Pearson Confidence Intervals [p_lo, p_hi]
// from Layer-1 PHY/SMC calibration directly into symbolic verification!
// ============================================================================

mdp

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
// Uncertainty multiplier for RQ4 sensitivity (1.0 = exact 95% Clopper-Pearson CI; >1.0 = wider robustness test)
const double CI_SCALE;

// --- 95% Clopper-Pearson CI Bounds (from calibrated_params.json) ---
const double GP_FAST_LOS_C  = 0.03608;
const double GP_FAST_LOS_HW = 0.00153;
const double GP_FAST_NLOS_C = 0.08297;
const double GP_FAST_NLOS_HW= 0.00223;

const double GP_S128_LOS_C  = 0.00183;
const double GP_S128_LOS_HW = 0.00038;
const double GP_S128_NLOS_C = 0.00240;
const double GP_S128_NLOS_HW= 0.00042;
const double AL_S128_LOS_C  = 0.35518;
const double AL_S128_NLOS_C = 0.44210;
const double AL_S128_HW     = 0.00400;

const double GP_S256_LOS_C  = 0.00048;
const double GP_S256_LOS_HW = 0.00021;
const double GP_S256_NLOS_C = 0.00030;
const double GP_S256_NLOS_HW= 0.00017;
const double AL_S256_LOS_C  = 0.64792;
const double AL_S256_NLOS_C = 0.68517;
const double AL_S256_HW     = 0.00380;

const double P_CONSIST_STR  = 0.18750;
const double P_CONSIST_FAST = 0.09375;

const double E_PRE_OK    = 114.12;
const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27;
const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98;
const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40;
const double E_S256_FAIL = 381.46;

formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula gp_c =
    (cur_mode = 2) ?
        ((STAGE1_STS = 128) ? (ch = 0 ? GP_S128_LOS_C : GP_S128_NLOS_C)
                            : (ch = 0 ? GP_S256_LOS_C : GP_S256_NLOS_C))
        : (ch = 0 ? GP_FAST_LOS_C : GP_FAST_NLOS_C);

formula gp_hw =
    (cur_mode = 2) ?
        ((STAGE1_STS = 128) ? (ch = 0 ? GP_S128_LOS_HW : GP_S128_NLOS_HW)
                            : (ch = 0 ? GP_S256_LOS_HW : GP_S256_NLOS_HW))
        : (ch = 0 ? GP_FAST_LOS_HW : GP_FAST_NLOS_HW);

formula c_mult = (RULE_MODE = 2 & valid_cnt >= 1 & cur_mode != 0) ? (cur_mode = 2 ? P_CONSIST_STR : P_CONSIST_FAST) : 1.0;

// Strictly positive lower bounds for graph-preserving PRISM mdp
formula gp_lo = max(0.000001, (gp_c - CI_SCALE * gp_hw) * c_mult);
formula gp_hi = min(0.25,     (gp_c + CI_SCALE * gp_hw) * c_mult);

formula al_c  = (STAGE1_STS = 128) ? (ch = 0 ? AL_S128_LOS_C : AL_S128_NLOS_C)
                                   : (ch = 0 ? AL_S256_LOS_C : AL_S256_NLOS_C);
formula al_hw = (STAGE1_STS = 128) ? AL_S128_HW : AL_S256_HW;
formula al_lo = max(0.01, al_c - CI_SCALE * al_hw);
formula al_hi = min(0.74, al_c + CI_SCALE * al_hw);

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_mdp_attack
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

    // Injection in Non-Strict Mode (2 outcomes: gp_hit or miss, no alarm)
    [atk_inject] (phase = 1) & can_continue & (cur_mode != 2) ->
        [gp_lo, gp_hi]         : (last_mode' = cur_mode) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [1 - gp_hi, 1 - gp_lo] : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    // Injection in Strict Mode (3 outcomes: gp_hit, alarm, or miss)
    [atk_inject] (phase = 1) & can_continue & (cur_mode = 2) ->
        [gp_lo, gp_hi]                           : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [al_lo, al_hi]                           : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + [1 - gp_hi - al_hi, 1 - gp_lo - al_lo]   : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_jam] (phase = 1) & can_continue ->
        1.0 : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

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
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (valid_cnt' = min(valid_cnt + 1, M_REQ)) & (phase' = (valid_cnt + 1 >= M_REQ ? 3 : 1));

    [acc_str_fail] (phase = 2) & (round < K_MAX) & (last_mode = 2) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = ((POLICY_ID = 3 & last_alarm) ? 4 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = ((POLICY_ID = 3 & last_alarm) ? 4 : 1));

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
