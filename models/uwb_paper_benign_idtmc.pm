// ============================================================================
// v3 PRISM 4.10.1 Native IDTMC — Benign Environment
// Uses exact asymmetric Clopper-Pearson intervals + honest benign NLoS false alarms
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
const double CI_SCALE;

// --- Exact Asymmetric Clopper-Pearson Bounds (N=80,000) ---
const double DF_L = 0.015075; const double DF_L_DL = 0.000821; const double DF_L_DH = 0.000868;
const double DF_N = 0.175187; const double DF_N_DL = 0.002618; const double DF_N_DH = 0.002650;

const double D128_L = 0.015513; const double D128_L_DL = 0.000834; const double D128_L_DH = 0.000879;
const double D128_N = 0.265700; const double D128_N_DL = 0.003050; const double D128_N_DH = 0.003072;
const double BA128_N = 0.006340; const double BA128_N_DL = 0.000520; const double BA128_N_DH = 0.000566;

const double D256_L = 0.016088; const double D256_L_DL = 0.000849; const double D256_L_DH = 0.000895;
const double D256_N = 0.307900; const double D256_N_DL = 0.003190; const double D256_N_DH = 0.003208;
const double BA256_N = 0.000400; const double BA256_N_DL = 0.000118; const double BA256_N_DH = 0.000167;

const double E_PRE_OK    = 114.12; const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27; const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98; const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40; const double E_S256_FAIL = 381.46;

formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1 | POLICY_ID = 4) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula dr_lo = max(0.001,
    (cur_mode = 2) ?
        ((STAGE1_STS = 128) ? (ch = 0 ? D128_L - CI_SCALE * D128_L_DL : D128_N - CI_SCALE * D128_N_DL)
                            : (ch = 0 ? D256_L - CI_SCALE * D256_L_DL : D256_N - CI_SCALE * D256_N_DL))
        : (ch = 0 ? DF_L - CI_SCALE * DF_L_DL : DF_N - CI_SCALE * DF_N_DL));

formula dr_hi = min(0.85,
    (cur_mode = 2) ?
        ((STAGE1_STS = 128) ? (ch = 0 ? D128_L + CI_SCALE * D128_L_DH : D128_N + CI_SCALE * D128_N_DH)
                            : (ch = 0 ? D256_L + CI_SCALE * D256_L_DH : D256_N + CI_SCALE * D256_N_DH))
        : (ch = 0 ? DF_L + CI_SCALE * DF_L_DH : DF_N + CI_SCALE * DF_N_DH));

formula ba_lo = max(0.00005, (STAGE1_STS = 128) ? BA128_N - CI_SCALE * BA128_N_DL : BA256_N - CI_SCALE * BA256_N_DL);
formula ba_hi = min(0.08,    (STAGE1_STS = 128) ? BA128_N + CI_SCALE * BA128_N_DH : BA256_N + CI_SCALE * BA256_N_DH);

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS) &
    (POLICY_ID != 4 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_idtmc_benign_v3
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

    // Non-strict or LoS strict (no benign false alarm)
    [legit_round] (phase = 1) & can_continue & !(cur_mode = 2 & ch = 1) ->
        [1 - dr_hi, 1 - dr_lo] : (last_mode' = cur_mode) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [dr_lo, dr_hi]         : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    // Strict NLoS (includes honest benign false-alarm interval)
    [legit_round] (phase = 1) & can_continue & (cur_mode = 2 & ch = 1) ->
        [1 - dr_hi - ba_hi, 1 - dr_lo - ba_lo] : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [ba_lo, ba_hi]                         : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + [dr_lo, dr_hi]                         : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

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

    [acc_str_fail] (phase = 2) & (round < K_MAX) & (last_mode = 2) & !last_ok ->
        (ch = 0 ? (1 - P_LN) : P_NL) : (ch' = 0) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (pre_fails' = (POLICY_ID = 4 & !escalated ? min(pre_fails + 1, K_MAX) : pre_fails)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = (last_alarm ? 4 : 1))
      + (ch = 0 ? P_LN : (1 - P_NL)) : (ch' = 1) & (round' = round + 1) & (high_used' = min(high_used + 1, K_MAX)) & (pre_fails' = (POLICY_ID = 4 & !escalated ? min(pre_fails + 1, K_MAX) : pre_fails)) & (valid_cnt' = (reset_on_fail ? 0 : valid_cnt)) & (phase' = (last_alarm ? 4 : 1));

    [done_loop] (phase = 3 | phase = 4) -> true;
endmodule

label "unlock" = (phase = 3);
label "done"   = (phase = 3 | phase = 4);

rewards "energy_uj"
    (phase = 2) & (last_mode = 0) &  last_ok : E_PRE_OK;
    (phase = 2) & (last_mode = 0) & !last_ok : E_PRE_FAIL;
    (phase = 2) & (last_mode = 1) &  last_ok : E_FAST_OK;
    (phase = 2) & (last_mode = 1) & !last_ok : E_FAST_FAIL;
    (phase = 2) & (last_mode = 2) &  last_ok : (STAGE1_STS = 128 ? E_S128_OK : E_S256_OK);
    (phase = 2) & (last_mode = 2) & !last_ok : (STAGE1_STS = 128 ? E_S128_FAIL : E_S256_FAIL);
endrewards
