#!/usr/bin/env perl
# Auto-generated mutant test stubs
# Generated: 2026-12-27 05:31:58
# Generator: scripts/test-generator-index
#
# DO NOT COMMIT without completing the TODO sections.
#
# HIGH/MEDIUM difficulty survivors have TODO stubs — these need real tests.
# LOW difficulty survivors appear as comment hints — worth improving.
#
# Stubs call new() for modules with a constructor, or show a class method
# placeholder for modules without one. Add arguments as needed.

use strict;
use warnings;
use Test::Most;

use_ok('Email::Abuse::Investigator');
use_ok('Email::Abuse::Investigator::DMARC');
use_ok('Email::Abuse::Investigator::DMARC::XARF');
use_ok('Email::Abuse::Investigator::Sender');

################################################################
# FILE: lib/Email/Abuse/Investigator.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: NUM_BOUNDARY_1868_25_< (HIGH) line 1868 in _risk_check_urls_and_domains() ---
# Source:  } elsif ($remaining <= 0) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_1868_25_< line 1868 in _risk_check_urls_and_domains()';
    # Suggested boundary values to test: -1, 0, 1
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1868 in _risk_check_urls_and_domains() to detect the mutant
    fail('NUM_BOUNDARY_1868_25_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_1967_2 (MEDIUM) line 1967 in abuse_report_text() ---
# Source:  if (@urls) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_1967_2 line 1967 in abuse_report_text()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1967 in abuse_report_text() to detect the mutant
    fail('COND_INV_1967_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_2126_22_< (HIGH) line 2126 in _compute_abuse_contacts() ---
# Source:  $role_counts{$_} > 1 ? "$_ (x$role_counts{$_})" : $_
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_2126_22_< line 2126 in _compute_abuse_contacts()';
    # Suggested boundary values to test: 0, 1, 2
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2126 in _compute_abuse_contacts() to detect the mutant
    fail('NUM_BOUNDARY_2126_22_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2148_5 (MEDIUM) line 2148 in _compute_abuse_contacts() ---
# Source:  if (@url_hosts) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2148_5 line 2148 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2148 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2148_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2224_4 (MEDIUM) line 2224 in _compute_abuse_contacts() ---
# Source:  if ($pa) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2224_4 line 2224 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2224 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2224_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2325_2 (MEDIUM) line 2325 in _compute_abuse_contacts() ---
# Source:  if ($unsub) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2325_2 line 2325 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2325 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2325_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2336_4 (MEDIUM) line 2336 in _compute_abuse_contacts() ---
# Source:  if ($pa) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2336_4 line 2336 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2336 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2336_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2612_2 (MEDIUM) line 2612 in form_contacts() ---
# Source:  if ($orig) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2612_2 line 2612 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2612 in form_contacts() to detect the mutant
    fail('COND_INV_2612_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2614_3 (MEDIUM) line 2614 in form_contacts() ---
# Source:  if ($pa && $pa->{form}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2614_3 line 2614 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2614 in form_contacts() to detect the mutant
    fail('COND_INV_2614_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2648_3 (MEDIUM) line 2648 in form_contacts() ---
# Source:  if ($pa && $pa->{form}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2648_3 line 2648 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2648 in form_contacts() to detect the mutant
    fail('COND_INV_2648_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2703_2 (MEDIUM) line 2703 in form_contacts() ---
# Source:  if ($auth->{dkim_domain}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2703_2 line 2703 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2703 in form_contacts() to detect the mutant
    fail('COND_INV_2703_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2705_3 (MEDIUM) line 2705 in form_contacts() ---
# Source:  if ($pa && $pa->{form}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2705_3 line 2705 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2705 in form_contacts() to detect the mutant
    fail('COND_INV_2705_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2719_2 (MEDIUM) line 2719 in form_contacts() ---
# Source:  if ($unsub) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2719_2 line 2719 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2719 in form_contacts() to detect the mutant
    fail('COND_INV_2719_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2726_4 (MEDIUM) line 2726 in form_contacts() ---
# Source:  if ($pa && $pa->{form}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2726_4 line 2726 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2726 in form_contacts() to detect the mutant
    fail('COND_INV_2726_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_2984_46_< (HIGH) line 2984 in report() ---
# Source:  if (defined $line && length("$line $w") > $ROLE_WRAP_LEN) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_2984_46_< line 2984 in report()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2984 in report() to detect the mutant
    fail('NUM_BOUNDARY_2984_46_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3337_4 (MEDIUM) line 3337 in _extract_ip_from_received() ---
# Source:  return $ip if $ip =~ /:/;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3337_4 line 3337 in _extract_ip_from_received()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3337 in _extract_ip_from_received() to detect the mutant
    fail('BOOL_NEGATE_3337_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3450_57_< (HIGH) line 3450 in _extract_and_resolve_urls() ---
# Source:  if ($HAS_ANYEVENT_DNS && scalar(keys %hostname_needed) > 1) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3450_57_< line 3450 in _extract_and_resolve_urls()';
    # Suggested boundary values to test: 0, 1, 2
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3450 in _extract_and_resolve_urls() to detect the mutant
    fail('NUM_BOUNDARY_3450_57_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3515_29_< (HIGH) line 3515 in _is_redirect_cloaker() ---
# Source:  return 1 if length($host) > length($suffix)
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3515_29_< line 3515 in _is_redirect_cloaker()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3515 in _is_redirect_cloaker() to detect the mutant
    fail('NUM_BOUNDARY_3515_29_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3552_2 (MEDIUM) line 3552 in _follow_redirect_chain() ---
# Source:  if ($_cache) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3552_2 line 3552 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3552 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3552_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3554_3 (MEDIUM) line 3554 in _follow_redirect_chain() ---
# Source:  return $cached if defined $cached;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3554_3 line 3554 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3554 in _follow_redirect_chain() to detect the mutant
    fail('BOOL_NEGATE_3554_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3559_2 (MEDIUM) line 3559 in _follow_redirect_chain() ---
# Source:  unless (defined $self->{_ua_nofollow}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_3559_2 line 3559 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3559 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3559_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3565_3 (MEDIUM) line 3565 in _follow_redirect_chain() ---
# Source:  if ($HAS_CONN_CACHE) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3565_3 line 3565 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3565 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3565_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3581_3 (MEDIUM) line 3581 in _follow_redirect_chain() ---
# Source:  if ($res->is_redirect()) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3581_3 line 3581 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3581 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3581_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3587_4 (MEDIUM) line 3587 in _follow_redirect_chain() ---
# Source:  if ($loc !~ m{^https?://}i) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3587_4 line 3587 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3587 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3587_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3599_4 (MEDIUM) line 3599 in _follow_redirect_chain() ---
# Source:  if ($body =~ m{<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3599_4 line 3599 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3599 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3599_4: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3620_2 (MEDIUM) line 3620 in _follow_redirect_chain() ---
# Source:  return $final;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3620_2 line 3620 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3620 in _follow_redirect_chain() to detect the mutant
    fail('BOOL_NEGATE_3620_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3663_5 (MEDIUM) line 3663 in _parallel_resolve_hosts() ---
# Source:  if (@answers) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3663_5 line 3663 in _parallel_resolve_hosts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3663 in _parallel_resolve_hosts() to detect the mutant
    fail('COND_INV_3663_5: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3669_29_< (HIGH) line 3669 in _parallel_resolve_hosts() ---
# Source:  $cv->send if --$pending <= 0;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3669_29_< line 3669 in _parallel_resolve_hosts()';
    # Suggested boundary values to test: -1, 0, 1
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3669 in _parallel_resolve_hosts() to detect the mutant
    fail('NUM_BOUNDARY_3669_29_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3820_2 (MEDIUM) line 3820 in _extract_and_analyse_domains() ---
# Source:  if ($unsub) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3820_2 line 3820 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3820 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3820_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3910_3 (MEDIUM) line 3910 in _analyse_domain() ---
# Source:  if ($cached) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3910_3 line 3910 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3910 in _analyse_domain() to detect the mutant
    fail('COND_INV_3910_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3912_4 (MEDIUM) line 3912 in _analyse_domain() ---
# Source:  return $cached;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3912_4 line 3912 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3912 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3912_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3936_3 (MEDIUM) line 3936 in _analyse_domain() ---
# Source:  if(my $mxq = $res->search($domain, 'MX')) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3936_3 line 3936 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3936 in _analyse_domain() to detect the mutant
    fail('COND_INV_3936_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3939_4 (MEDIUM) line 3939 in _analyse_domain() ---
# Source:  if ($best) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3939_4 line 3939 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3939 in _analyse_domain() to detect the mutant
    fail('COND_INV_3939_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3943_5 (MEDIUM) line 3943 in _analyse_domain() ---
# Source:  if ($mx_ip) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3943_5 line 3943 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3943 in _analyse_domain() to detect the mutant
    fail('COND_INV_3943_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3953_3 (MEDIUM) line 3953 in _analyse_domain() ---
# Source:  if(my $nsq = $res->search($domain, 'NS')) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3953_3 line 3953 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3953 in _analyse_domain() to detect the mutant
    fail('COND_INV_3953_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3957_4 (MEDIUM) line 3957 in _analyse_domain() ---
# Source:  if ($first) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3957_4 line 3957 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3957 in _analyse_domain() to detect the mutant
    fail('COND_INV_3957_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3961_5 (MEDIUM) line 3961 in _analyse_domain() ---
# Source:  if ($ns_ip) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3961_5 line 3961 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3961 in _analyse_domain() to detect the mutant
    fail('COND_INV_3961_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4058_3 (MEDIUM) line 4058 in _resolve_host() ---
# Source:  return $cached_ip if defined $cached_ip;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4058_3 line 4058 in _resolve_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4058 in _resolve_host() to detect the mutant
    fail('BOOL_NEGATE_4058_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4072_4 (MEDIUM) line 4072 in _resolve_host() ---
# Source:  if ($query) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4072_4 line 4072 in _resolve_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4072 in _resolve_host() to detect the mutant
    fail('COND_INV_4072_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4074_6 (MEDIUM) line 4074 in _resolve_host() ---
# Source:  if ($rr->type eq 'A') {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4074_6 line 4074 in _resolve_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4074 in _resolve_host() to detect the mutant
    fail('COND_INV_4074_6: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4119_3 (MEDIUM) line 4119 in _reverse_dns() ---
# Source:  if ($query) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4119_3 line 4119 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4119 in _reverse_dns() to detect the mutant
    fail('COND_INV_4119_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4121_5 (MEDIUM) line 4121 in _reverse_dns() ---
# Source:  return $rr->ptrdname if $rr->type eq 'PTR';
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4121_5 line 4121 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4121 in _reverse_dns() to detect the mutant
    fail('BOOL_NEGATE_4121_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4128_2 (MEDIUM) line 4128 in _reverse_dns() ---
# Source:  return scalar gethostbyaddr(inet_aton($ip), AF_INET);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4128_2 line 4128 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4128 in _reverse_dns() to detect the mutant
    fail('BOOL_NEGATE_4128_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4155_3 (MEDIUM) line 4155 in _whois_ip() ---
# Source:  return $cached if $cached;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4155_3 line 4155 in _whois_ip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4155 in _whois_ip() to detect the mutant
    fail('BOOL_NEGATE_4155_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4266_2 (MEDIUM) line 4266 in _rdap_lookup() ---
# Source:  if(!defined($ua)) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4266_2 line 4266 in _rdap_lookup()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4266 in _rdap_lookup() to detect the mutant
    fail('COND_INV_4266_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4272_3 (MEDIUM) line 4272 in _rdap_lookup() ---
# Source:  if($HAS_CONN_CACHE) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4272_3 line 4272 in _rdap_lookup()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4272 in _rdap_lookup() to detect the mutant
    fail('COND_INV_4272_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4286_2 (MEDIUM) line 4286 in _rdap_lookup() ---
# Source:  unless ($safe_ip =~ /\A\d{1,3}(?:\.\d{1,3}){3}\z/
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_4286_2 line 4286 in _rdap_lookup()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4286 in _rdap_lookup() to detect the mutant
    fail('COND_INV_4286_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4297_2 (MEDIUM) line 4297 in _rdap_lookup() ---
# Source:  return $self->_parse_rdap_json($res->decoded_content());
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4297_2 line 4297 in _rdap_lookup()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4297 in _rdap_lookup() to detect the mutant
    fail('BOOL_NEGATE_4297_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4314_2 (MEDIUM) line 4314 in _parse_rdap_json() ---
# Source:  if(defined($data->{'handle'}) && !ref($data->{'handle'}) && length($data->{'handle'})) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4314_2 line 4314 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4314 in _parse_rdap_json() to detect the mutant
    fail('COND_INV_4314_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4317_2 (MEDIUM) line 4317 in _parse_rdap_json() ---
# Source:  if(defined($data->{'country'}) && !ref($data->{'country'}) && $data->{'country'} =~ /\A([A-Za-z]{2})\z/) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4317_2 line 4317 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4317 in _parse_rdap_json() to detect the mutant
    fail('COND_INV_4317_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4329_3 (MEDIUM) line 4329 in _parse_rdap_json() ---
# Source:  if($roles{'abuse'}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4329_3 line 4329 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4329 in _parse_rdap_json() to detect the mutant
    fail('COND_INV_4329_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4337_3 (MEDIUM) line 4337 in _parse_rdap_json() ---
# Source:  if($roles{'registrant'}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4337_3 line 4337 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4337 in _parse_rdap_json() to detect the mutant
    fail('COND_INV_4337_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4352_2 (MEDIUM) line 4352 in _parse_rdap_json() ---
# Source:  if(!defined($org) && defined($data->{'name'}) && !ref($data->{'name'}) && length($data->{'name'})) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4352_2 line 4352 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4352 in _parse_rdap_json() to detect the mutant
    fail('COND_INV_4352_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4357_2 (MEDIUM) line 4357 in _parse_rdap_json() ---
# Source:  return \%info;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4357_2 line 4357 in _parse_rdap_json()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4357 in _parse_rdap_json() to detect the mutant
    fail('BOOL_NEGATE_4357_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4366_2 (MEDIUM) line 4366 in _rdap_entities() ---
# Source:  return $out unless(ref($node) eq 'HASH');
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4366_2 line 4366 in _rdap_entities()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4366 in _rdap_entities() to detect the mutant
    fail('BOOL_NEGATE_4366_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4368_2 (MEDIUM) line 4368 in _rdap_entities() ---
# Source:  if(ref($node->{'entities'}) eq 'ARRAY') {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4368_2 line 4368 in _rdap_entities()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4368 in _rdap_entities() to detect the mutant
    fail('COND_INV_4368_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4376_2 (MEDIUM) line 4376 in _rdap_entities() ---
# Source:  return $out;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4376_2 line 4376 in _rdap_entities()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4376 in _rdap_entities() to detect the mutant
    fail('BOOL_NEGATE_4376_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4385_54_> (HIGH) line 4385 in _rdap_entity_emails() ---
# Source:  return unless(ref($vcard) eq 'ARRAY' && @{ $vcard } >= 2 && ref($vcard->[1]) eq 'ARRAY');
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip >= to >
#   Numeric boundary flip >= to <
#   Numeric boundary flip >= to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4385_54_> line 4385 in _rdap_entity_emails()';
    # Suggested boundary values to test: 1, 2, 3
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4385 in _rdap_entity_emails() to detect the mutant
    fail('NUM_BOUNDARY_4385_54_>: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4389_51_> (HIGH) line 4389 in _rdap_entity_emails() ---
# Source:  next unless(ref($prop) eq 'ARRAY' && @{ $prop } >= 4);
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip >= to >
#   Numeric boundary flip >= to <
#   Numeric boundary flip >= to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4389_51_> line 4389 in _rdap_entity_emails()';
    # Suggested boundary values to test: 3, 4, 5
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4389 in _rdap_entity_emails() to detect the mutant
    fail('NUM_BOUNDARY_4389_51_>: replace with real assertion');
}

# --- SURVIVOR: COND_INV_4397_3 (MEDIUM) line 4397 in _rdap_entity_emails() ---
# Source:  if(ref($prop->[1]) eq 'HASH') {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_4397_3 line 4397 in _rdap_entity_emails()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4397 in _rdap_entity_emails() to detect the mutant
    fail('COND_INV_4397_3: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4417_54_> (HIGH) line 4417 in _rdap_entity_org() ---
# Source:  return unless(ref($vcard) eq 'ARRAY' && @{ $vcard } >= 2 && ref($vcard->[1]) eq 'ARRAY');
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip >= to >
#   Numeric boundary flip >= to <
#   Numeric boundary flip >= to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4417_54_> line 4417 in _rdap_entity_org()';
    # Suggested boundary values to test: 1, 2, 3
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4417 in _rdap_entity_org() to detect the mutant
    fail('NUM_BOUNDARY_4417_54_>: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4421_51_> (HIGH) line 4421 in _rdap_entity_org() ---
# Source:  next unless(ref($prop) eq 'ARRAY' && @{ $prop } >= 4);
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip >= to >
#   Numeric boundary flip >= to <
#   Numeric boundary flip >= to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4421_51_> line 4421 in _rdap_entity_org()';
    # Suggested boundary values to test: 3, 4, 5
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4421 in _rdap_entity_org() to detect the mutant
    fail('NUM_BOUNDARY_4421_51_>: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4438_2 (MEDIUM) line 4438 in _rdap_entity_org() ---
# Source:  return $org if(defined($org));
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4438_2 line 4438 in _rdap_entity_org()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4438 in _rdap_entity_org() to detect the mutant
    fail('BOOL_NEGATE_4438_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4439_2 (MEDIUM) line 4439 in _rdap_entity_org() ---
# Source:  return $fn if(defined($fn) && (!defined($kind) || $kind eq 'org' || $kind eq 'group'));
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4439_2 line 4439 in _rdap_entity_org()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4439 in _rdap_entity_org() to detect the mutant
    fail('BOOL_NEGATE_4439_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4518_31_< (HIGH) line 4518 in _raw_whois() ---
# Source:  if ($@ || !defined $n || $n <= 0) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4518_31_< line 4518 in _raw_whois()';
    # Suggested boundary values to test: -1, 0, 1
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4518 in _raw_whois() to detect the mutant
    fail('NUM_BOUNDARY_4518_31_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4522_30_< (HIGH) line 4522 in _raw_whois() ---
# Source:  last if !defined($n) || $n <= 0;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4522_30_< line 4522 in _raw_whois()';
    # Suggested boundary values to test: -1, 0, 1
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4522 in _raw_whois() to detect the mutant
    fail('NUM_BOUNDARY_4522_30_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4699_3 (MEDIUM) line 4699 in _provider_abuse_for_host() ---
# Source:  return $self->{provider_abuse}->{$host} if $self->{provider_abuse}->{$host};
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4699_3 line 4699 in _provider_abuse_for_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4699 in _provider_abuse_for_host() to detect the mutant
    fail('BOOL_NEGATE_4699_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4755_3 (MEDIUM) line 4755 in _registrable() ---
# Source:  return $root if $root;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4755_3 line 4755 in _registrable()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4755 in _registrable() to detect the mutant
    fail('BOOL_NEGATE_4755_3: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4760_26_< (HIGH) line 4760 in _registrable() ---
# Source:  return $host if @labels <= 2;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4760_26_< line 4760 in _registrable()';
    # Suggested boundary values to test: 1, 2, 3
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4760 in _registrable() to detect the mutant
    fail('NUM_BOUNDARY_4760_26_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_5009_2 (MEDIUM) line 5009 in _parse_date_to_epoch() ---
# Source:  return ($y-1970)*365.25*$SECS_PER_DAY + ($m-1)*30.5*$SECS_PER_DAY + ($d-1)*$SECS_PER_DAY;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_5009_2 line 5009 in _parse_date_to_epoch()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 5009 in _parse_date_to_epoch() to detect the mutant
    fail('BOOL_NEGATE_5009_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_3337_4 line 3337 in _extract_ip_from_received() ---
# Source:  return $ip if $ip =~ /:/;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3337_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3515_3 line 3515 in _is_redirect_cloaker() ---
# Source:  return 1 if length($host) > length($suffix)
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3515_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3554_3 line 3554 in _follow_redirect_chain() ---
# Source:  return $cached if defined $cached;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3554_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3620_2 line 3620 in _follow_redirect_chain() ---
# Source:  return $final;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3620_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3912_4 line 3912 in _analyse_domain() ---
# Source:  return $cached;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3912_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4058_3 line 4058 in _resolve_host() ---
# Source:  return $cached_ip if defined $cached_ip;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4058_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4121_5 line 4121 in _reverse_dns() ---
# Source:  return $rr->ptrdname if $rr->type eq 'PTR';
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4121_5: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4128_2 line 4128 in _reverse_dns() ---
# Source:  return scalar gethostbyaddr(inet_aton($ip), AF_INET);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4128_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4155_3 line 4155 in _whois_ip() ---
# Source:  return $cached if $cached;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4155_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4297_2 line 4297 in _rdap_lookup() ---
# Source:  return $self->_parse_rdap_json($res->decoded_content());
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4297_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4357_2 line 4357 in _parse_rdap_json() ---
# Source:  return \%info;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4357_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4366_2 line 4366 in _rdap_entities() ---
# Source:  return $out unless(ref($node) eq 'HASH');
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4366_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4376_2 line 4376 in _rdap_entities() ---
# Source:  return $out;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4376_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4438_2 line 4438 in _rdap_entity_org() ---
# Source:  return $org if(defined($org));
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4438_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4439_2 line 4439 in _rdap_entity_org() ---
# Source:  return $fn if(defined($fn) && (!defined($kind) || $kind eq 'org' || $kind eq 'group'));
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4439_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4699_3 line 4699 in _provider_abuse_for_host() ---
# Source:  return $self->{provider_abuse}->{$host} if $self->{provider_abuse}->{$host};
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4699_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4755_3 line 4755 in _registrable() ---
# Source:  return $root if $root;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4755_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_5009_2 line 5009 in _parse_date_to_epoch() ---
# Source:  return ($y-1970)*365.25*$SECS_PER_DAY + ($m-1)*30.5*$SECS_PER_DAY + ($d-1)*$SECS_PER_DAY;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_5009_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/DMARC.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: BOOL_NEGATE_939_2 (MEDIUM) line 939 in _is_ours() ---
# Source:  return 0 unless(defined($ip) && length($ip));
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_939_2 line 939 in _is_ours()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 939 in _is_ours() to detect the mutant
    fail('BOOL_NEGATE_939_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1226_2 (MEDIUM) line 1226 in _text_in() ---
# Source:  return $EMPTY unless($node);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1226_2 line 1226 in _text_in()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1226 in _text_in() to detect the mutant
    fail('BOOL_NEGATE_1226_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1250_2 (MEDIUM) line 1250 in _clean() ---
# Source:  return $EMPTY unless defined $text;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1250_2 line 1250 in _clean()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1250 in _clean() to detect the mutant
    fail('BOOL_NEGATE_1250_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1263_2 (MEDIUM) line 1263 in _first_line() ---
# Source:  return $EMPTY unless defined $error;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1263_2 line 1263 in _first_line()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1263 in _first_line() to detect the mutant
    fail('BOOL_NEGATE_1263_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1267_2 (MEDIUM) line 1267 in _first_line() ---
# Source:  return $line // $EMPTY;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1267_2 line 1267 in _first_line()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1267 in _first_line() to detect the mutant
    fail('BOOL_NEGATE_1267_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1275_2 (MEDIUM) line 1275 in _number_at() ---
# Source:  return 0 unless($text =~ /\A\d+\z/);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1275_2 line 1275 in _number_at()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1275 in _number_at() to detect the mutant
    fail('BOOL_NEGATE_1275_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_939_2 line 939 in _is_ours() ---
# Source:  return 0 unless(defined($ip) && length($ip));
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_939_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1226_2 line 1226 in _text_in() ---
# Source:  return $EMPTY unless($node);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1226_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1250_2 line 1250 in _clean() ---
# Source:  return $EMPTY unless defined $text;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1250_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1263_2 line 1263 in _first_line() ---
# Source:  return $EMPTY unless defined $error;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1263_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1267_2 line 1267 in _first_line() ---
# Source:  return $line // $EMPTY;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1267_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1275_2 line 1275 in _number_at() ---
# Source:  return 0 unless($text =~ /\A\d+\z/);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1275_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/DMARC/XARF.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: NUM_BOUNDARY_474_47_> (HIGH) line 474 in _facts() ---
# Source:  $begin = $from if(!defined($begin) || $from < $begin);
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip < to >
#   Numeric boundary flip < to <=
#   Numeric boundary flip < to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_474_47_> line 474 in _facts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 474 in _facts() to detect the mutant
    fail('NUM_BOUNDARY_474_47_>: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_475_47_< (HIGH) line 475 in _facts() ---
# Source:  $end   = $to   if(!defined($end)   || $to   > $end);
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_475_47_< line 475 in _facts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 475 in _facts() to detect the mutant
    fail('NUM_BOUNDARY_475_47_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_556_2 (MEDIUM) line 556 in _period() ---
# Source:  return sprintf('%s to %s UTC',
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_556_2 line 556 in _period()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 556 in _period() to detect the mutant
    fail('BOOL_NEGATE_556_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_597_2 (MEDIUM) line 597 in _content_type() ---
# Source:  return 'application/zip'  if($bytes =~ /\APK\x03\x04/);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_597_2 line 597 in _content_type()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 597 in _content_type() to detect the mutant
    fail('BOOL_NEGATE_597_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_556_2 line 556 in _period() ---
# Source:  return sprintf('%s to %s UTC',
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
# ok($obj->..., 'RETURN_UNDEF_556_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_597_2 line 597 in _content_type() ---
# Source:  return 'application/zip'  if($bytes =~ /\APK\x03\x04/);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
# ok($obj->..., 'RETURN_UNDEF_597_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/Sender.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: COND_INV_341_2 (MEDIUM) line 341 in send() ---
# Source:  if(my $var = $args{'dump_env'}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_341_2 line 341 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 341 in send() to detect the mutant
    fail('COND_INV_341_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_343_3 (MEDIUM) line 343 in send() ---
# Source:  if(length($path) && open(my $fh, '>', $path)) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_343_3 line 343 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 343 in send() to detect the mutant
    fail('COND_INV_343_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_383_3 (MEDIUM) line 383 in send() ---
# Source:  return 0;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_383_3 line 383 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 383 in send() to detect the mutant
    fail('BOOL_NEGATE_383_3: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_383_3 line 383 in send() ---
# Source:  return 0;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::Sender');
# ok($obj->..., 'RETURN_UNDEF_383_3: add assertion here');

done_testing();
