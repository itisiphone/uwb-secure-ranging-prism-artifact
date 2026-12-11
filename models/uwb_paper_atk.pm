// ============================================================================
// v3 Paper-Grade IEEE 802.15.4z HRP UWB Secure Ranging — Attack Model (MDP)
// Fixes ALL review critiques:
//   - Fair CIR noise-floor alarm abort on ALL Strict policies (POLICY_ID=1,2,3,4)
//   - Fair Static_Strict_EarlyAbort baseline (POLICY_ID=4)
//   - 3-tier power-adaptive adversary (stealth / mid / boost) + jam + silent
//   - Explicit KEY_NEARBY switch for Distant-Key vs. Nearby/Relayed-Key DoS
//   - Swept P_CONSIST_OVRD for uniform vs. attacker-targeted lag consistency
// ============================================================================

mdp

// POLICY_ID:
//   0 = Static_Fast (STS=64)
//   1 = Static_Strict (Hardened STS=128/256 + Fair Alarm Abort)
//   2 = Naive_Adaptive (Fast unlock allowed; escalates on 1st fail, no cap)
//   3 = HASP (Pre-screen NO unlock -> 1-way Strict + Alarm Abort + U_max cap)
//   4 = Static_Strict_EarlyAbort (Fair baseline: aborts after MAX_PRE_FAILS initial misses)
const int POLICY_ID;
const int RULE_MODE;          // 0=M-of-K, 1=Consec-M, 2=Consec-M + Consistency
const int STAGE1_STS;         // 128 or 256
const int K_MAX;
const int M_REQ;
const int MAX_HIGH_ROUNDS;
const int MAX_PRE_FAILS;
const bool KEY_NEARBY;        // false=Distant key; true=Nearby/relayed key can pass pre-screen
const double P_CONSIST_OVRD;  // 0.1875 (uniform W_bs=16), 0.50 (semi-targeted), 1.00 (perfect lag)
const double P_INIT_NLOS;
const double P_LN;
const double P_NL;

// --- Layer-1 v3 Calibrated Probabilities (N=80,000, calibrated_params.json) ---
const double P_GP_FAST_L    = 0.036513;
const double P_GP_FAST_N    = 0.081613;

// Hardened STS-128: 3 attacker power tiers (stealth=-7.5dB, mid=-9.0dB, boost=-10.5dB)
const double P_GP_128_ST_L  = 0.000100; const double P_GP_128_ST_N = 0.000375;
const double P_AL_128_ST_L  = 0.074413; const double P_AL_128_ST_N = 0.142712;

const double P_GP_128_MD_L  = 0.001638; const double P_GP_128_MD_N = 0.002325;
const double P_AL_128_MD_L  = 0.356762; const double P_AL_128_MD_N = 0.444875;

const double P_GP_128_BS_L  = 0.008250; const double P_GP_128_BS_N = 0.009737;
const double P_AL_128_BS_L  = 0.707612; const double P_AL_128_BS_N = 0.756238;

// Hardened STS-256: 3 attacker power tiers (stealth=-9.5dB, mid=-11.5dB, boost=-13.0dB)
const double P_GP_256_ST_L  = 0.000001; const double P_GP_256_ST_N = 0.000001;
const double P_AL_256_ST_L  = 0.094875; const double P_AL_256_ST_N = 0.140613;

const double P_GP_256_MD_L  = 0.000200; const double P_GP_256_MD_N = 0.000175;
const double P_AL_256_MD_L  = 0.528175; const double P_AL_256_MD_N = 0.577287;

const double P_GP_256_BS_L  = 0.001325; const double P_GP_256_BS_N = 0.001475;
const double P_AL_256_BS_L  = 0.826625; const double P_AL_256_BS_N = 0.845925;

// --- Layer-1 Calibrated DW3000 State-Level Energy (uJ) & Latency (us) ---
const double E_PRE_OK    = 114.12; const double E_PRE_FAIL  = 140.40;
const double E_FAST_OK   = 245.27; const double E_FAST_FAIL = 274.32;
const double E_S128_OK   = 280.98; const double E_S128_FAIL = 310.03;
const double E_S256_OK   = 352.40; const double E_S256_FAIL = 381.46;

const double T_PRE_OK    = 820.0;  const double T_PRE_FAIL  = 650.0;
const double T_FAST_OK   = 1918.0; const double T_FAST_FAIL = 1770.0;
const double T_S128_OK   = 2110.0; const double T_S128_FAIL = 1962.0;
const double T_S256_OK   = 2494.0; const double T_S256_FAIL = 2346.0;

// Active Mode: 0=PreScreen, 1=Fast, 2=Strict
formula cur_mode =
    (POLICY_ID = 0) ? 1 :
    (POLICY_ID = 1 | POLICY_ID = 4) ? 2 :
    (POLICY_ID = 2) ? (escalated ? 2 : 1) :
    (escalated ? 2 : 0);

formula c_mult = (RULE_MODE = 2 & valid_cnt >= 1 & cur_mode != 0)
                 ? (cur_mode = 2 ? P_CONSIST_OVRD : (P_CONSIST_OVRD * 0.5))
                 : 1.0;

// Non-strict Ghost Peak prob
formula p_gp_fast_eff = (ch = 0 ? P_GP_FAST_L : P_GP_FAST_N) * (cur_mode = 1 ? c_mult : 1.0);

// Strict 3-tier probabilities
formula p_gp_st = ((STAGE1_STS = 128) ? (ch = 0 ? P_GP_128_ST_L : P_GP_128_ST_N)
                                      : (ch = 0 ? P_GP_256_ST_L : P_GP_256_ST_N)) * c_mult;
formula p_al_st = (STAGE1_STS = 128) ? (ch = 0 ? P_AL_128_ST_L : P_AL_128_ST_N)
                                     : (ch = 0 ? P_AL_256_ST_L : P_AL_256_ST_N);

formula p_gp_md = ((STAGE1_STS = 128) ? (ch = 0 ? P_GP_128_MD_L : P_GP_128_MD_N)
                                      : (ch = 0 ? P_GP_256_MD_L : P_GP_256_MD_N)) * c_mult;
formula p_al_md = (STAGE1_STS = 128) ? (ch = 0 ? P_AL_128_MD_L : P_AL_128_MD_N)
                                     : (ch = 0 ? P_AL_256_MD_L : P_AL_256_MD_N);

formula p_gp_bs = ((STAGE1_STS = 128) ? (ch = 0 ? P_GP_128_BS_L : P_GP_128_BS_N)
                                      : (ch = 0 ? P_GP_256_BS_L : P_GP_256_BS_N)) * c_mult;
formula p_al_bs = (STAGE1_STS = 128) ? (ch = 0 ? P_AL_128_BS_L : P_AL_128_BS_N)
                                     : (ch = 0 ? P_AL_256_BS_L : P_AL_256_BS_N);

formula reset_on_fail = (RULE_MODE >= 1);

// FAIR Early-Abort: POLICY_ID=4 aborts after MAX_PRE_FAILS initial consecutive fails (while valid_cnt=0 & never passed)
formula can_continue =
    (round < K_MAX) &
    (POLICY_ID != 3 | !escalated | high_used < MAX_HIGH_ROUNDS) &
    (POLICY_ID != 3 | escalated  | pre_fails < MAX_PRE_FAILS) &
    (POLICY_ID != 4 | escalated  | pre_fails < MAX_PRE_FAILS);

module uwb_attack_v3
    phase : [0..4] init 0;
    ch    : [0..1] init 0;
    round : [0..12] init 0;
    valid_cnt : [0..6] init 0;
    escalated : bool init false; // For POLICY_ID=3: in Stage 1; for POLICY_ID=4: >=1 valid round seen
    high_used : [0..12] init 0;
    pre_fails : [0..12] init 0;
    last_mode : [0..2] init 0;
    last_ok   : bool init false;
    last_alarm: bool init false;

    [init_ch] (phase = 0) ->
        (1 - P_INIT_NLOS) : (ch' = 0) & (phase' = 1)
      + P_INIT_NLOS       : (ch' = 1) & (phase' = 1);

    // --- Non-Strict Mode Actions (Pre-screen or Fast STS-64) ---
    [atk_inj_fast] (phase = 1) & can_continue & (cur_mode != 2) ->
        p_gp_fast_eff       : (last_mode' = cur_mode) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + (1 - p_gp_fast_eff) : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    // If KEY_NEARBY=true, attacker can let/relay nearby genuine key pass initial Pre-screen (HASP)
    // OR pass 1st strict round of Static_EA (POLICY_ID=4) to symmetrically defeat initial early-abort!
    [atk_pass_pre] (phase = 1) & can_continue & (cur_mode = 0) & KEY_NEARBY ->
        1.0 : (last_mode' = 0) & (last_ok' = true) & (last_alarm' = false) & (phase' = 2);

    [atk_pass_ea] (phase = 1) & can_continue & (POLICY_ID = 4) & !escalated & KEY_NEARBY ->
        1.0 : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (escalated' = true) & (phase' = 2);

    // --- Strict Mode: 3-Tier Power-Adaptive Adversary Actions ---
    [atk_inj_stealth] (phase = 1) & can_continue & (cur_mode = 2) ->
        p_gp_st                : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + p_al_st                : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + (1 - p_gp_st - p_al_st): (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_inj_mid] (phase = 1) & can_continue & (cur_mode = 2) ->
        p_gp_md                : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + p_al_md                : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + (1 - p_gp_md - p_al_md): (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_inj_boost] (phase = 1) & can_continue & (cur_mode = 2) ->
        p_gp_bs                : (last_mode' = 2) & (last_ok' = true)  & (last_alarm' = false) & (phase' = 2)
      + p_al_bs                : (last_mode' = 2) & (last_ok' = false) & (last_alarm' = true)  & (phase' = 2)
      + (1 - p_gp_bs - p_al_bs): (last_mode' = 2) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    // Universal Jam & Silent Actions
    [atk_jam] (phase = 1) & can_continue ->
        1.0 : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [atk_silent] (phase = 1) & can_continue ->
        1.0 : (last_mode' = cur_mode) & (last_ok' = false) & (last_alarm' = false) & (phase' = 2);

    [abort_budget] (phase = 1) & !can_continue -> (phase' = 4);

    // --- Accounting + Blind Verifier State Update + Gilbert-Elliott Channel Transition ---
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

    // FAIR: ALL policies running Strict mode (1, 2 escalated, 3, 4) abort on CIR noise-floor alarm!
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
