#!/usr/bin/env perl
# Auto-generated mutant test stubs
# Generated: 2026-12-16 19:36:59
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

# --- SURVIVOR: NUM_BOUNDARY_1696_25_< (HIGH) line 1696 in _risk_check_auth() ---
# Source:  # Purpose:
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_1696_25_< line 1696 in _risk_check_auth()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1696 in _risk_check_auth() to detect the mutant
    fail('NUM_BOUNDARY_1696_25_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_1801_2 (MEDIUM) line 1801 in _risk_check_identity() ---
# Source:  # MIME-encoded Subject (potential filter evasion)
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_1801_2 line 1801 in _risk_check_identity()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1801 in _risk_check_identity() to detect the mutant
    fail('COND_INV_1801_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_1961_22_< (HIGH) line 1961 in abuse_report_text() ---
# Source:  '';
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_1961_22_< line 1961 in abuse_report_text()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1961 in abuse_report_text() to detect the mutant
    fail('NUM_BOUNDARY_1961_22_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_1983_5 (MEDIUM) line 1983 in abuse_report_text() ---
# Source:  push @out, 'ABUSE CONTACTS:';
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_1983_5 line 1983 in abuse_report_text()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1983 in abuse_report_text() to detect the mutant
    fail('COND_INV_1983_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2059_4 (MEDIUM) line 2059 in abuse_report_text() ---
# Source:  C<form_contacts()> instead.  Addresses at the internet address registries are
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2059_4 line 2059 in abuse_report_text()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2059 in abuse_report_text() to detect the mutant
    fail('COND_INV_2059_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2160_2 (MEDIUM) line 2160 in _compute_abuse_contacts() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2160_2 line 2160 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2160 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2160_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2171_4 (MEDIUM) line 2171 in _compute_abuse_contacts() ---
# Source:  if ($pa) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2171_4 line 2171 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2171 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2171_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2280_2 (MEDIUM) line 2280 in _compute_abuse_contacts() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2280_2 line 2280 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2280 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2280_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2282_3 (MEDIUM) line 2282 in _compute_abuse_contacts() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2282_3 line 2282 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2282 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2282_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2316_3 (MEDIUM) line 2316 in _compute_abuse_contacts() ---
# Source:  address => $pa->{email},
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2316_3 line 2316 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2316 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2316_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2371_2 (MEDIUM) line 2371 in _compute_abuse_contacts() ---
# Source:  =head2 provider_abuse_for_host()
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2371_2 line 2371 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2371 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2371_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2373_3 (MEDIUM) line 2373 in _compute_abuse_contacts() ---
# Source:  Looks up one host name in the provider table.  It needs no message and does no
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2373_3 line 2373 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2373 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2373_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2387_2 (MEDIUM) line 2387 in _compute_abuse_contacts() ---
# Source:  A host or domain name.  If the full name is not in the table, parts are
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2387_2 line 2387 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2387 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2387_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2394_4 (MEDIUM) line 2394 in _compute_abuse_contacts() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2394_4 line 2394 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2394 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2394_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_2659_46_< (HIGH) line 2659 in form_contacts() ---
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_2659_46_< line 2659 in form_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2659 in form_contacts() to detect the mutant
    fail('NUM_BOUNDARY_2659_46_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3012_4 (MEDIUM) line 3012 in report() ---
# Source:  #   injection from any string that will appear in a report or abuse email.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3012_4 line 3012 in report()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3012 in report() to detect the mutant
    fail('BOOL_NEGATE_3012_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3125_57_< (HIGH) line 3125 in _split_message() ---
# Source:  push @{ $self->{_sending_sw} }, {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3125_57_< line 3125 in _split_message()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3125 in _split_message() to detect the mutant
    fail('NUM_BOUNDARY_3125_57_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3189_29_< (HIGH) line 3189 in _decode_multipart() ---
# Source:  next unless $part =~ /\S/;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3189_29_< line 3189 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3189 in _decode_multipart() to detect the mutant
    fail('NUM_BOUNDARY_3189_29_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3223_2 (MEDIUM) line 3223 in _decode_multipart() ---
# Source:  if    ($pct =~ /text\/html/i)    { $self->{_body_html}  .= $decoded }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3223_2 line 3223 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3223 in _decode_multipart() to detect the mutant
    fail('BOOL_NEGATE_3223_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3226_2 (MEDIUM) line 3226 in _decode_multipart() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3226_2 line 3226 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3226 in _decode_multipart() to detect the mutant
    fail('COND_INV_3226_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3228_3 (MEDIUM) line 3228 in _decode_multipart() ---
# Source:  # _decode_body( $body, $cte ) -> string
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3228_3 line 3228 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3228 in _decode_multipart() to detect the mutant
    fail('BOOL_NEGATE_3228_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3233_2 (MEDIUM) line 3233 in _decode_multipart() ---
# Source:  # Entry criteria:
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_3233_2 line 3233 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3233 in _decode_multipart() to detect the mutant
    fail('COND_INV_3233_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3239_3 (MEDIUM) line 3239 in _decode_multipart() ---
# Source:  #   7bit/8bit/binary or unrecognised.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3239_3 line 3239 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3239 in _decode_multipart() to detect the mutant
    fail('COND_INV_3239_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3255_3 (MEDIUM) line 3255 in _decode_body() ---
# Source:  # -----------------------------------------------------------------------
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3255_3 line 3255 in _decode_body()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3255 in _decode_body() to detect the mutant
    fail('COND_INV_3255_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3261_4 (MEDIUM) line 3261 in _decode_body() ---
# Source:  #   or fall back to X-Originating-IP.  Enrich with rDNS and WHOIS.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3261_4 line 3261 in _decode_body()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3261 in _decode_body() to detect the mutant
    fail('COND_INV_3261_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3273_4 (MEDIUM) line 3273 in _decode_body() ---
# Source:  #   Results are also stored in the CHI cross-message cache if available.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3273_4 line 3273 in _decode_body()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3273 in _decode_body() to detect the mutant
    fail('COND_INV_3273_4: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3294_2 (MEDIUM) line 3294 in _find_origin() ---
# Source:  unless (@candidates) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3294_2 line 3294 in _find_origin()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3294 in _find_origin() to detect the mutant
    fail('BOOL_NEGATE_3294_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3337_5 (MEDIUM) line 3337 in _extract_ip_from_received() ---
# Source:  return $ip if $ip =~ /:/;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3337_5 line 3337 in _extract_ip_from_received()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3337 in _extract_ip_from_received() to detect the mutant
    fail('COND_INV_3337_5: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3342_29_< (HIGH) line 3342 in _extract_ip_from_received() ---
# Source:  return $ip;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3342_29_< line 3342 in _extract_ip_from_received()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3342 in _extract_ip_from_received() to detect the mutant
    fail('NUM_BOUNDARY_3342_29_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3493_2 (MEDIUM) line 3493 in _extract_and_resolve_urls() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3493_2 line 3493 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3493 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3493_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3583_3 (MEDIUM) line 3583 in _follow_redirect_chain() ---
# Source:  my $loc = $res->header('Location');
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3583_3 line 3583 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3583 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3583_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3585_4 (MEDIUM) line 3585 in _follow_redirect_chain() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3585_4 line 3585 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3585 in _follow_redirect_chain() to detect the mutant
    fail('BOOL_NEGATE_3585_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3609_3 (MEDIUM) line 3609 in _follow_redirect_chain() ---
# Source:  last unless defined $dest;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3609_3 line 3609 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3609 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3609_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3612_4 (MEDIUM) line 3612 in _follow_redirect_chain() ---
# Source:  } else {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3612_4 line 3612 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3612 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3612_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3616_5 (MEDIUM) line 3616 in _follow_redirect_chain() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3616_5 line 3616 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3616 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3616_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3626_3 (MEDIUM) line 3626 in _follow_redirect_chain() ---
# Source:  #   Resolve multiple hostnames to IPs in parallel using AnyEvent::DNS.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3626_3 line 3626 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3626 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3626_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3630_4 (MEDIUM) line 3630 in _follow_redirect_chain() ---
# Source:  # Entry criteria:
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3630_4 line 3630 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3630 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3630_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3634_5 (MEDIUM) line 3634 in _follow_redirect_chain() ---
# Source:  #
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3634_5 line 3634 in _follow_redirect_chain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3634 in _follow_redirect_chain() to detect the mutant
    fail('COND_INV_3634_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3731_3 (MEDIUM) line 3731 in _extract_http_urls() ---
# Source:  # -----------------------------------------------------------------------
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3731_3 line 3731 in _extract_http_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3731 in _extract_http_urls() to detect the mutant
    fail('BOOL_NEGATE_3731_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3745_4 (MEDIUM) line 3745 in _extract_http_urls() ---
# Source:  #
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3745_4 line 3745 in _extract_http_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3745 in _extract_http_urls() to detect the mutant
    fail('COND_INV_3745_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3747_6 (MEDIUM) line 3747 in _extract_http_urls() ---
# Source:  #   Network I/O per domain via _analyse_domain().
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3747_6 line 3747 in _extract_http_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3747 in _extract_http_urls() to detect the mutant
    fail('COND_INV_3747_6: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3791_3 (MEDIUM) line 3791 in _extract_and_analyse_domains() ---
# Source:  my %header_sources = (
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3791_3 line 3791 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3791 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3791_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3793_5 (MEDIUM) line 3793 in _extract_and_analyse_domains() ---
# Source:  'reply-to'    => 'Reply-To: header',
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3793_5 line 3793 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3793 in _extract_and_analyse_domains() to detect the mutant
    fail('BOOL_NEGATE_3793_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3800_2 (MEDIUM) line 3800 in _extract_and_analyse_domains() ---
# Source:  for $self->_domains_from_text($val);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3800_2 line 3800 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3800 in _extract_and_analyse_domains() to detect the mutant
    fail('BOOL_NEGATE_3800_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3826_3 (MEDIUM) line 3826 in _extract_and_analyse_domains() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3826_3 line 3826 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3826 in _extract_and_analyse_domains() to detect the mutant
    fail('BOOL_NEGATE_3826_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3928_2 (MEDIUM) line 3928 in _analyse_domain() ---
# Source:  # MX and NS lookups require Net::DNS
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3928_2 line 3928 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3928 in _analyse_domain() to detect the mutant
    fail('COND_INV_3928_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3934_3 (MEDIUM) line 3934 in _analyse_domain() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3934_3 line 3934 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3934 in _analyse_domain() to detect the mutant
    fail('COND_INV_3934_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3948_2 (MEDIUM) line 3948 in _analyse_domain() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_3948_2 line 3948 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3948 in _analyse_domain() to detect the mutant
    fail('COND_INV_3948_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3963_2 (MEDIUM) line 3963 in _analyse_domain() ---
# Source:  my $nw = $self->_whois_ip($ns_ip);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3963_2 line 3963 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3963 in _analyse_domain() to detect the mutant
    fail('COND_INV_3963_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3964_2 (MEDIUM) line 3964 in _analyse_domain() ---
# Source:  $info{ns_org}   = $nw->{org}   if $nw->{org};
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3964_2 line 3964 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3964 in _analyse_domain() to detect the mutant
    fail('COND_INV_3964_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3967_2 (MEDIUM) line 3967 in _analyse_domain() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3967_2 line 3967 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3967 in _analyse_domain() to detect the mutant
    fail('COND_INV_3967_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3974_2 (MEDIUM) line 3974 in _analyse_domain() ---
# Source:  $info{whois_raw} = substr($domain_whois, 0, $WHOIS_RAW_MAX);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3974_2 line 3974 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3974 in _analyse_domain() to detect the mutant
    fail('COND_INV_3974_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3976_2 (MEDIUM) line 3976 in _analyse_domain() ---
# Source:  # Registrar name
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3976_2 line 3976 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3976 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3976_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4053_31_< (HIGH) line 4053 in _resolve_host() ---
# Source:  return $host if $host =~ /^\d{1,3}(?:\.\d{1,3}){3}$/;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4053_31_< line 4053 in _resolve_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4053 in _resolve_host() to detect the mutant
    fail('NUM_BOUNDARY_4053_31_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4057_30_< (HIGH) line 4057 in _resolve_host() ---
# Source:  my $cached_ip = $_cache->get("resolve:$host");
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4057_30_< line 4057 in _resolve_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4057 in _resolve_host() to detect the mutant
    fail('NUM_BOUNDARY_4057_30_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4201_3 (MEDIUM) line 4201 in _domain_whois() ---
# Source:  return unless $server;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4201_3 line 4201 in _domain_whois()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4201 in _domain_whois() to detect the mutant
    fail('BOOL_NEGATE_4201_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4257_3 (MEDIUM) line 4257 in _parse_domain_whois_abuse() ---
# Source:  #   $ip is validated before being interpolated into the RDAP URL path to
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4257_3 line 4257 in _parse_domain_whois_abuse()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4257 in _parse_domain_whois_abuse() to detect the mutant
    fail('BOOL_NEGATE_4257_3: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4262_26_< (HIGH) line 4262 in _rdap_lookup() ---
# Source:  my ($self, $ip) = @_;
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4262_26_< line 4262 in _rdap_lookup()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4262 in _rdap_lookup() to detect the mutant
    fail('NUM_BOUNDARY_4262_26_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4522_2 (MEDIUM) line 4522 in _raw_whois() ---
# Source:  last if !defined($n) || $n <= 0;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4522_2 line 4522 in _raw_whois()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4522 in _raw_whois() to detect the mutant
    fail('BOOL_NEGATE_4522_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_3012_4 line 3012 in report() ---
# Source:  #   injection from any string that will appear in a report or abuse email.
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3012_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3189_3 line 3189 in _decode_multipart() ---
# Source:  next unless $part =~ /\S/;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3189_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3223_2 line 3223 in _decode_multipart() ---
# Source:  if    ($pct =~ /text\/html/i)    { $self->{_body_html}  .= $decoded }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3223_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3228_3 line 3228 in _decode_multipart() ---
# Source:  # _decode_body( $body, $cte ) -> string
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3228_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3294_2 line 3294 in _find_origin() ---
# Source:  unless (@candidates) {
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3294_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3585_4 line 3585 in _follow_redirect_chain() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3585_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3731_3 line 3731 in _extract_http_urls() ---
# Source:  # -----------------------------------------------------------------------
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3731_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3793_5 line 3793 in _extract_and_analyse_domains() ---
# Source:  'reply-to'    => 'Reply-To: header',
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3793_5: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3800_2 line 3800 in _extract_and_analyse_domains() ---
# Source:  for $self->_domains_from_text($val);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3800_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3826_3 line 3826 in _extract_and_analyse_domains() ---
# Source:  }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3826_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3976_2 line 3976 in _analyse_domain() ---
# Source:  # Registrar name
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3976_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4201_3 line 4201 in _domain_whois() ---
# Source:  return unless $server;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4201_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4257_3 line 4257 in _parse_domain_whois_abuse() ---
# Source:  #   $ip is validated before being interpolated into the RDAP URL path to
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4257_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4522_2 line 4522 in _raw_whois() ---
# Source:  last if !defined($n) || $n <= 0;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4522_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/DMARC.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: BOOL_NEGATE_767_2 (MEDIUM) line 767 in abuse_groups() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_767_2 line 767 in abuse_groups()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 767 in abuse_groups() to detect the mutant
    fail('BOOL_NEGATE_767_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_824_2 (MEDIUM) line 824 in abuse_groups() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_824_2 line 824 in abuse_groups()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 824 in abuse_groups() to detect the mutant
    fail('BOOL_NEGATE_824_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1051_2 (MEDIUM) line 1051 in _provider_from_org() ---
# Source:  return $entry if($entry);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1051_2 line 1051 in _provider_from_org()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1051 in _provider_from_org() to detect the mutant
    fail('BOOL_NEGATE_1051_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1075_2 (MEDIUM) line 1075 in _read_file() ---
# Source:  if(defined($size) && $size > $MAX_FILE_BYTES);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1075_2 line 1075 in _read_file()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1075 in _read_file() to detect the mutant
    fail('BOOL_NEGATE_1075_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1088_2 (MEDIUM) line 1088 in _read_file() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1088_2 line 1088 in _read_file()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1088 in _read_file() to detect the mutant
    fail('BOOL_NEGATE_1088_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1092_2 (MEDIUM) line 1092 in _read_file() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1092_2 line 1092 in _read_file()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1092 in _read_file() to detect the mutant
    fail('BOOL_NEGATE_1092_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1100_2 (MEDIUM) line 1100 in _read_gzip() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1100_2 line 1100 in _read_gzip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1100 in _read_gzip() to detect the mutant
    fail('BOOL_NEGATE_1100_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_767_2 line 767 in abuse_groups() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_767_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_824_2 line 824 in abuse_groups() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_824_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1051_2 line 1051 in _provider_from_org() ---
# Source:  return $entry if($entry);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1051_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1075_2 line 1075 in _read_file() ---
# Source:  if(defined($size) && $size > $MAX_FILE_BYTES);
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1075_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1088_2 line 1088 in _read_file() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1088_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1092_2 line 1092 in _read_file() ---
# Source:  }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1092_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1100_2 line 1100 in _read_gzip() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1100_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/DMARC/XARF.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: NUM_BOUNDARY_253_47_> (HIGH) line 253 in v3() ---
# Source:  =item C<$group> (hashref, required)
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip < to >
#   Numeric boundary flip < to <=
#   Numeric boundary flip < to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_253_47_> line 253 in v3()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 253 in v3() to detect the mutant
    fail('NUM_BOUNDARY_253_47_>: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_254_47_< (HIGH) line 254 in v3() ---
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_254_47_< line 254 in v3()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 254 in v3() to detect the mutant
    fail('NUM_BOUNDARY_254_47_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_334_2 (MEDIUM) line 334 in v4() ---
# Source:  =head2 types
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_334_2 line 334 in v4()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 334 in v4() to detect the mutant
    fail('BOOL_NEGATE_334_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_334_2 line 334 in v4() ---
# Source:  =head2 types
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
# ok($obj->..., 'RETURN_UNDEF_334_2: add assertion here');

################################################################
# FILE: lib/Email/Abuse/Investigator/Sender.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: COND_INV_171_2 (MEDIUM) line 171 ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_171_2 line 171';
    # NOTE:  is a class method — call directly.
    my $result = Email::Abuse::Investigator::Sender->(...);
    # ok($result, 'COND_INV_171_2: add assertion here');
    # TODO: exercise line 171 to detect the mutant
    fail('COND_INV_171_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_196_2 (MEDIUM) line 196 ---
# Source:  preamble       an arrayref of lines that a client without MIME support sees
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_196_2 line 196';
    # NOTE:  is a class method — call directly.
    my $result = Email::Abuse::Investigator::Sender->(...);
    # ok($result, 'COND_INV_196_2: add assertion here');
    # TODO: exercise line 196 to detect the mutant
    fail('COND_INV_196_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_198_3 (MEDIUM) line 198 ---
# Source:  Each part is a hashref with C<headers>, an arrayref of header lines, and
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_198_3 line 198';
    # NOTE:  is a class method — call directly.
    my $result = Email::Abuse::Investigator::Sender->(...);
    # ok($result, 'COND_INV_198_3: add assertion here');
    # TODO: exercise line 198 to detect the mutant
    fail('COND_INV_198_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_235_3 (MEDIUM) line 235 ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_235_3 line 235';
    # NOTE:  is a class method — call directly.
    my $result = Email::Abuse::Investigator::Sender->(...);
    # ok($result, 'BOOL_NEGATE_235_3: add assertion here');
    # TODO: exercise line 235 to detect the mutant
    fail('BOOL_NEGATE_235_3: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_235_3 line 235 ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE:  is a class method — call directly.
# e.g. my $result = Email::Abuse::Investigator::Sender->(...);
# ok($result, 'RETURN_UNDEF_235_3: add assertion here');

done_testing();
