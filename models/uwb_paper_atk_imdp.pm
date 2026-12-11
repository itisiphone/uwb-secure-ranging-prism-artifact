// ============================================================================
// v3 PRISM 4.10.1 Native IMDP — Attack Environment
// Uses EXACT asymmetric 95% Clopper-Pearson intervals at CI_SCALE=1.0, and
// asymmetric parametric sensitivity stress-test envelopes for CI_SCALE > 1.0,
// with 3-tier power-adaptive adversary + fair alarm-abort on all strict policies.
// ============================================================================

mdp

const int POLICY_ID;
const int RULE_MODE;
const int STAGE1_STS;
const int K_MAX;
const int M_REQ;
const int MAX_HIGH_ROUNDS;
const int MAX_PRE_FAILS;
const double P_CONSIST_OVRD;
const double P_INIT_NLOS;
const double P_LN;
const double P_NL;
const double CI_SCALE; // 1.0 = exact asymmetric 95% CP CI; >1.0 = sensitivity stress envelope

// --- Exact Asymmetric Clopper-Pearson Center & (d_lo, d_hi) ---
// Fast STS-64
const double GF_L = 0.036513; const double GF_L_DL = 0.001278; const double GF_L_DH = 0.001322;
const double GF_N = 0.081613; const double GF_N_DL = 0.001878; const double GF_N_DH = 0.001917;

// STS-128: stealth, mid, boost
const double G128_ST_L = 0.000100; const double G128_ST_L_DL = 0.000049; const double G128_ST_L_DH = 0.000097;
const double G128_ST_N = 0.000375; const double G128_ST_N_DL = 0.000112; const double G128_ST_N_DH = 0.000160;
const double A128_ST_L = 0.074413; const double A128_ST_N = 0.142712; const double A128_ST_D = 0.002400;

const double G128_MD_L = 0.001638; const double G128_MD_L_DL = 0.000258; const double G128_MD_L_DH = 0.000305;
const double G128_MD_N = 0.002325; const double G128_MD_N_DL = 0.000311; const double G128_MD_N_DH = 0.000358;
const double A128_MD_L = 0.356762; const double A128_MD_N = 0.444875; const double A128_MD_D = 0.003450;

const double G128_BS_L = 0.008250; const double G128_BS_L_DL = 0.000604; const double G128_BS_L_DH = 0.000651;
const double G128_BS_N = 0.009737; const double G128_BS_N_DL = 0.000657; const double G128_BS_N_DH = 0.000705;
const double A128_BS_L = 0.707612; const double A128_BS_N = 0.756238; const double A128_BS_D = 0.003150;

// STS-256: stealth, mid, boost
const double G256_ST_L = 0.000002; const double G256_ST_L_DL = 0.000001; const double G256_ST_L_DH = 0.000044;
const double G256_ST_N = 0.000002; const double G256_ST_N_DL = 0.000001; const double G256_ST_N_DH = 0.000044;
const double A256_ST_L = 0.094875; const double A256_ST_N = 0.140613; const double A256_ST_D = 0.002400;

const double G256_MD_L = 0.000200; const double G256_MD_L_DL = 0.000077; const double G256_MD_L_DH = 0.000125;
const double G256_MD_N = 0.000175; const double G256_MD_N_DL = 0.000071; const double G256_MD_N_DH = 0.000119;
const double A256_MD_L = 0.528175; const double A256_MD_N = 0.577287; const double A256_MD_D = 0.003460;

const double G256_BS_L = 0.001325; const double G256_BS_L_DL = 0.000229; const double G256_BS_L_DH = 0.000277;
const double G256_BS_N = 0.001475; const double G256_BS_N_DL = 0.000243; const double G256_BS_N_DH = 0.000291;
const double A256_BS_L = 0.826625; const double A256_BS_N = 0.845925; const double A256_BS_D = 0.002650;

const double E_PRE_OK    = 114.12; const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27; const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98; const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40; const double E_S256_FAIL = 381.46;

formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1 | POLICY_ID = 4) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula c_mult = (RULE_MODE = 2 & valid_cnt >= 1 & cur_mode != 0)
                 ? (cur_mode = 2 ? P_CONSIST_OVRD : (P_CONSIST_OVRD * 0.5))
                 : 1.0;

formula gf_lo = max(0.000001, ((ch = 0 ? (GF_L - CI_SCALE * GF_L_DL) : (GF_N - CI_SCALE * GF_N_DL))) * (cur_mode = 1 ? c_mult : 1.0));
formula gf_hi = min(0.25,     ((ch = 0 ? (GF_L + CI_SCALE * GF_L_DH) : (GF_N + CI_SCALE * GF_N_DH))) * (cur_mode = 1 ? c_mult : 1.0));

// Strict 3-tier asymmetric intervals
formula g_st_lo = max(0.0000005, ((STAGE1_STS = 128) ? (ch = 0 ? G128_ST_L - CI_SCALE * G128_ST_L_DL : G128_ST_N - CI_SCALE * G128_ST_N_DL)
                                                     : (ch = 0 ? G256_ST_L - CI_SCALE * G256_ST_L_DL : G256_ST_N - CI_SCALE * G256_ST_N_DL)) * c_mult);
formula g_st_hi = min(0.10,      ((STAGE1_STS = 128) ? (ch = 0 ? G128_ST_L + CI_SCALE * G128_ST_L_DH : G128_ST_N + CI_SCALE * G128_ST_N_DH)
                                                     : (ch = 0 ? G256_ST_L + CI_SCALE * G256_ST_L_DH : G256_ST_N + CI_SCALE * G256_ST_N_DH)) * c_mult);
formula a_st_lo = max(0.01, ((STAGE1_STS = 128) ? (ch = 0 ? A128_ST_L : A128_ST_N) : (ch = 0 ? A256_ST_L : A256_ST_N)) - CI_SCALE * A128_ST_D);
formula a_st_hi = min(0.85, ((STAGE1_STS = 128) ? (ch = 0 ? A128_ST_L : A128_ST_N) : (ch = 0 ? A256_ST_L : A256_ST_N)) + CI_SCALE * A128_ST_D);

formula g_md_lo = max(0.0000005, ((STAGE1_STS = 128) ? (ch = 0 ? G128_MD_L - CI_SCALE * G128_MD_L_DL : G128_MD_N - CI_SCALE * G128_MD_N_DL)
                                                     : (ch = 0 ? G256_MD_L - CI_SCALE * G256_MD_L_DL : G256_MD_N - CI_SCALE * G256_MD_N_DL)) * c_mult);
formula g_md_hi = min(0.10,      ((STAGE1_STS = 128) ? (ch = 0 ? G128_MD_L + CI_SCALE * G128_MD_L_DH : G128_MD_N + CI_SCALE * G128_MD_N_DH)
                                                     : (ch = 0 ? G256_MD_L + CI_SCALE * G256_MD_L_DH : G256_MD_N + CI_SCALE * G256_MD_N_DH)) * c_mult);
formula a_md_lo = max(0.01, ((STAGE1_STS = 128) ? (ch = 0 ? A128_MD_L : A128_MD_N) : (ch = 0 ? A256_MD_L : A256_MD_N)) - CI_SCALE * A128_MD_D);
formula a_md_hi = min(0.85, ((STAGE1_STS = 128) ? (ch = 0 ? A128_MD_L : A128_MD_N) : (ch = 0 ? A256_MD_L : A256_MD_N)) + CI_SCALE * A128_MD_D);

formula g_bs_lo = max(0.0000005, ((STAGE1_STS = 128) ? (ch = 0 ? G128_BS_L - CI_SCALE * G128_BS_L_DL : G128_BS_N - CI_SCALE * G128_BS_N_DL)
                                                     : (ch = 0 ? G256_BS_L - CI_SCALE * G256_BS_L_DL : G256_BS_N - CI_SCALE * G256_BS_N_DL)) * c_mult);
formula g_bs_hi = min(0.10,      ((STAGE1_STS = 128) ? (ch = 0 ? G128_BS_L + CI_SCALE * G128_BS_L_DH : G128_BS_N + CI_SCALE * G128_BS_N_DH)
                                                     : (ch = 0 ? G256_BS_L + CI_SCALE * G256_BS_L_DH : G256_BS_N + CI_SCALE * G256_BS_N_DH)) * c_mult);
formula a_bs_lo = max(0.01, ((STAGE1_STS = 128) ? (ch = 0 ? A128_BS_L : A128_BS_N) : (ch = 0 ? A256_BS_L : A256_BS_N)) - CI_SCALE * A128_BS_D);
formula a_bs_hi = min(0.88, ((STAGE1_STS = 128) ? (ch = 0 ? A128_BS_L : A128_BS_N) : (ch = 0 ? A256_BS_L : A256_BS_N)) + CI_SCALE * A128_BS_D);

formula reset_on_fail = (RULE_MODE >= 1);

formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS) &
    (POLICY_ID != 4 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_imdp_attack_v3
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

    [atk_inj_fast] (phase = 1) & can_continue & (cur_mode != 2) ->
        [gf_lo, gf_hi]         : (last_mode' = cur_mode) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [1 - gf_hi, 1 - gf_lo] : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_inj_stealth] (phase = 1) & can_continue & (cur_mode = 2) ->
        [g_st_lo, g_st_hi]                         : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [a_st_lo, a_st_hi]                         : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + [1 - g_st_hi - a_st_hi, 1 - g_st_lo - a_st_lo] : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_inj_mid] (phase = 1) & can_continue & (cur_mode = 2) ->
        [g_md_lo, g_md_hi]                         : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [a_md_lo, a_md_hi]                         : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + [1 - g_md_hi - a_md_hi, 1 - g_md_lo - a_md_lo] : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_inj_boost] (phase = 1) & can_continue & (cur_mode = 2) ->
        [g_bs_lo, g_bs_hi]                         : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + [a_bs_lo, a_bs_hi]                         : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + [1 - g_bs_hi - a_bs_hi, 1 - g_bs_lo - a_bs_lo] : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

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
    [acc_pre_ok]    true : E_PRE_OK;
    [acc_pre_fail]  true : E_PRE_FAIL;
    [acc_fast_ok]   true : E_FAST_OK;
    [acc_fast_fail] true : E_FAST_FAIL;
    [acc_str_ok]    true : (STAGE1_STS = 128 ? E_S128_OK : E_S256_OK);
    [acc_str_fail]  true : (STAGE1_STS = 128 ? E_S128_FAIL : E_S256_FAIL);
endrewards
