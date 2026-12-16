#!/usr/bin/env perl
# Auto-generated mutant test stubs
# Generated: 2026-12-16 01:42:29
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
use Test::More;

use_ok('Email::Abuse::Investigator');
use_ok('Email::Abuse::Investigator::DMARC');
use_ok('Email::Abuse::Investigator::DMARC::XARF');
use_ok('Email::Abuse::Investigator::Sender');

################################################################
# FILE: lib/Email/Abuse/Investigator.pm
################################################################
# --- SURVIVORS (TODO stubs) ---

# --- SURVIVOR: NUM_BOUNDARY_1696_25_< (HIGH) line 1696 in _risk_check_urls_and_domains() ---
# Source:  my (%shortener_seen, %cloaker_seen, %url_host_seen);
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_1696_25_< line 1696 in _risk_check_urls_and_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1696 in _risk_check_urls_and_domains() to detect the mutant
    fail('NUM_BOUNDARY_1696_25_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_1801_2 (MEDIUM) line 1801 in _risk_check_urls_and_domains() ---
# Source:  =head3 API Specification
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_1801_2 line 1801 in _risk_check_urls_and_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1801 in _risk_check_urls_and_domains() to detect the mutant
    fail('COND_INV_1801_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_1961_22_< (HIGH) line 1961 in abuse_contacts() ---
# Source:  return @{ $self->{_contacts} };
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_1961_22_< line 1961 in abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1961 in abuse_contacts() to detect the mutant
    fail('NUM_BOUNDARY_1961_22_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_1983_5 (MEDIUM) line 1983 in _compute_abuse_contacts() ---
# Source:  my (%args) = @_;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_1983_5 line 1983 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 1983 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_1983_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2059_4 (MEDIUM) line 2059 in _compute_abuse_contacts() ---
# Source:  $add->(
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2059_4 line 2059 in _compute_abuse_contacts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2059 in _compute_abuse_contacts() to detect the mutant
    fail('COND_INV_2059_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2160_2 (MEDIUM) line 2160 in _compute_abuse_contacts() ---
# Source:  }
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
# Source:  C<undef> when no entry matches.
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
# Source:  =head3 Side Effects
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

# --- SURVIVOR: COND_INV_2316_3 (MEDIUM) line 2316 in provider_abuse_for_host() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2316_3 line 2316 in provider_abuse_for_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2316 in provider_abuse_for_host() to detect the mutant
    fail('COND_INV_2316_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2371_2 (MEDIUM) line 2371 in provider_abuse_for_network() ---
# Source:  (optional), and C<via>.  Returns an empty list if no form contacts are found.
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2371_2 line 2371 in provider_abuse_for_network()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2371 in provider_abuse_for_network() to detect the mutant
    fail('COND_INV_2371_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2373_3 (MEDIUM) line 2373 in provider_abuse_for_network() ---
# Source:  =head3 Side Effects
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2373_3 line 2373 in provider_abuse_for_network()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2373 in provider_abuse_for_network() to detect the mutant
    fail('COND_INV_2373_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2387_2 (MEDIUM) line 2387 in provider_abuse_for_network() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2387_2 line 2387 in provider_abuse_for_network()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2387 in provider_abuse_for_network() to detect the mutant
    fail('COND_INV_2387_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_2394_4 (MEDIUM) line 2394 in provider_abuse_for_network() ---
# Source:  form        => { type => 'string', regex => qr{^https?://} },
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_2394_4 line 2394 in provider_abuse_for_network()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2394 in provider_abuse_for_network() to detect the mutant
    fail('COND_INV_2394_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_2659_46_< (HIGH) line 2659 in report() ---
# Source:  for my $s (@sw) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_2659_46_< line 2659 in report()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 2659 in report() to detect the mutant
    fail('NUM_BOUNDARY_2659_46_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3012_4 (MEDIUM) line 3012 in _decode_multipart() ---
# Source:  my ($phdr_block, $pbody) = split /\r?\n\r?\n/, $part, 2;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3012_4 line 3012 in _decode_multipart()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3012 in _decode_multipart() to detect the mutant
    fail('BOOL_NEGATE_3012_4: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3125_57_< (HIGH) line 3125 in _find_origin() ---
# Source:  $candidates[0],
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3125_57_< line 3125 in _find_origin()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3125 in _find_origin() to detect the mutant
    fail('NUM_BOUNDARY_3125_57_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3189_29_< (HIGH) line 3189 in _is_private() ---
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3189_29_< line 3189 in _is_private()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3189 in _is_private() to detect the mutant
    fail('NUM_BOUNDARY_3189_29_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3223_2 (MEDIUM) line 3223 in _is_trusted() ---
# Source:  #   $self->{_body_plain} and $self->{_body_html} populated by _split_message().
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3223_2 line 3223 in _is_trusted()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3223 in _is_trusted() to detect the mutant
    fail('BOOL_NEGATE_3223_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3226_2 (MEDIUM) line 3226 in _is_trusted() ---
# Source:  #   Returns an arrayref of url hashrefs (possibly empty).
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3226_2 line 3226 in _is_trusted()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3226 in _is_trusted() to detect the mutant
    fail('COND_INV_3226_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3228_3 (MEDIUM) line 3228 in _is_trusted() ---
# Source:  # Side effects:
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3228_3 line 3228 in _is_trusted()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3228 in _is_trusted() to detect the mutant
    fail('BOOL_NEGATE_3228_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3233_2 (MEDIUM) line 3233 in _extract_and_resolve_urls() ---
# Source:  my $self = $_[0];
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_3233_2 line 3233 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3233 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3233_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3239_3 (MEDIUM) line 3239 in _extract_and_resolve_urls() ---
# Source:  my @urls = grep { !$url_seen{$_}++ } $self->_extract_http_urls($combined);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3239_3 line 3239 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3239 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3239_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3255_3 (MEDIUM) line 3255 in _extract_and_resolve_urls() ---
# Source:  my $dest = $self->_follow_redirect_chain($url);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3255_3 line 3255 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3255 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3255_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3261_4 (MEDIUM) line 3261 in _extract_and_resolve_urls() ---
# Source:  my %hostname_needed;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3261_4 line 3261 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3261 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3261_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3273_4 (MEDIUM) line 3273 in _extract_and_resolve_urls() ---
# Source:  for my $url (@urls) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3273_4 line 3273 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3273 in _extract_and_resolve_urls() to detect the mutant
    fail('COND_INV_3273_4: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3294_2 (MEDIUM) line 3294 in _extract_and_resolve_urls() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3294_2 line 3294 in _extract_and_resolve_urls()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3294 in _extract_and_resolve_urls() to detect the mutant
    fail('BOOL_NEGATE_3294_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3337_5 (MEDIUM) line 3337 in _is_redirect_cloaker() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3337_5 line 3337 in _is_redirect_cloaker()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3337 in _is_redirect_cloaker() to detect the mutant
    fail('COND_INV_3337_5: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_3342_29_< (HIGH) line 3342 in _is_redirect_cloaker() ---
# Source:  #   final destination.  Detects HTTP 3xx Location: redirects, HTML
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_3342_29_< line 3342 in _is_redirect_cloaker()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3342 in _is_redirect_cloaker() to detect the mutant
    fail('NUM_BOUNDARY_3342_29_<: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3493_2 (MEDIUM) line 3493 in _parallel_resolve_hosts() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3493_2 line 3493 in _parallel_resolve_hosts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3493 in _parallel_resolve_hosts() to detect the mutant
    fail('COND_INV_3493_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3583_3 (MEDIUM) line 3583 in _extract_and_analyse_domains() ---
# Source:  next unless $hop->{for} && $hop->{for} =~ /\@([\w.-]+)/;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3583_3 line 3583 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3583 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3583_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3585_4 (MEDIUM) line 3585 in _extract_and_analyse_domains() ---
# Source:  my $reg = _registrable($dom) // $dom;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3585_4 line 3585 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3585 in _extract_and_analyse_domains() to detect the mutant
    fail('BOOL_NEGATE_3585_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3609_3 (MEDIUM) line 3609 in _extract_and_analyse_domains() ---
# Source:  'reply-to'    => 'Reply-To: header',
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3609_3 line 3609 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3609 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3609_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3612_4 (MEDIUM) line 3612 in _extract_and_analyse_domains() ---
# Source:  );
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3612_4 line 3612 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3612 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3612_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3616_5 (MEDIUM) line 3616 in _extract_and_analyse_domains() ---
# Source:  for $self->_domains_from_text($val);
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3616_5 line 3616 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3616 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3616_5: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3626_3 (MEDIUM) line 3626 in _extract_and_analyse_domains() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3626_3 line 3626 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3626 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3626_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3630_4 (MEDIUM) line 3630 in _extract_and_analyse_domains() ---
# Source:  for my $dkim_d (@{ $auth->{dkim_domains} // [] }) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3630_4 line 3630 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3630 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3630_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3634_5 (MEDIUM) line 3634 in _extract_and_analyse_domains() ---
# Source:  # List-Unsubscribe identifies the ESP or bulk sender
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3634_5 line 3634 in _extract_and_analyse_domains()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3634 in _extract_and_analyse_domains() to detect the mutant
    fail('COND_INV_3634_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3731_3 (MEDIUM) line 3731 in _analyse_domain() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3731_3 line 3731 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3731 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3731_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3745_4 (MEDIUM) line 3745 in _analyse_domain() ---
# Source:  if ($HAS_NET_DNS) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3745_4 line 3745 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3745 in _analyse_domain() to detect the mutant
    fail('COND_INV_3745_4: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3747_6 (MEDIUM) line 3747 in _analyse_domain() ---
# Source:  tcp_timeout => $self->{timeout},
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3747_6 line 3747 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3747 in _analyse_domain() to detect the mutant
    fail('COND_INV_3747_6: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3791_3 (MEDIUM) line 3791 in _analyse_domain() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3791_3 line 3791 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3791 in _analyse_domain() to detect the mutant
    fail('COND_INV_3791_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3793_5 (MEDIUM) line 3793 in _analyse_domain() ---
# Source:  if ($domain_whois =~ /Registrar:\s*(.+)/i) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3793_5 line 3793 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3793 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3793_5: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3800_2 (MEDIUM) line 3800 in _analyse_domain() ---
# Source:  qr/Abuse Contact Email:\s*(\S+@\S+)/i,
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3800_2 line 3800 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3800 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3800_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3826_3 (MEDIUM) line 3826 in _analyse_domain() ---
# Source:  if (!$info{expires} && $domain_whois =~ $pat) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3826_3 line 3826 in _analyse_domain()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3826 in _analyse_domain() to detect the mutant
    fail('BOOL_NEGATE_3826_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3928_2 (MEDIUM) line 3928 in _reverse_dns() ---
# Source:  my ($self, $ip) = @_;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3928_2 line 3928 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3928 in _reverse_dns() to detect the mutant
    fail('COND_INV_3928_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3934_3 (MEDIUM) line 3934 in _reverse_dns() ---
# Source:  if ($query) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3934_3 line 3934 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3934 in _reverse_dns() to detect the mutant
    fail('COND_INV_3934_3: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3948_2 (MEDIUM) line 3948 in _reverse_dns() ---
# Source:  # -----------------------------------------------------------------------
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition unless to if
TODO: {
    local $TODO = 'Complete: COND_INV_3948_2 line 3948 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3948 in _reverse_dns() to detect the mutant
    fail('COND_INV_3948_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3963_2 (MEDIUM) line 3963 in _reverse_dns() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3963_2 line 3963 in _reverse_dns()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3963 in _reverse_dns() to detect the mutant
    fail('COND_INV_3963_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3964_2 (MEDIUM) line 3964 in _whois_ip() ---
# Source:  sub _whois_ip :Protected {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3964_2 line 3964 in _whois_ip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3964 in _whois_ip() to detect the mutant
    fail('COND_INV_3964_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3967_2 (MEDIUM) line 3967 in _whois_ip() ---
# Source:  # Check CHI cache before going to the network
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3967_2 line 3967 in _whois_ip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3967 in _whois_ip() to detect the mutant
    fail('COND_INV_3967_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_3974_2 (MEDIUM) line 3974 in _whois_ip() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_3974_2 line 3974 in _whois_ip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3974 in _whois_ip() to detect the mutant
    fail('COND_INV_3974_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_3976_2 (MEDIUM) line 3976 in _whois_ip() ---
# Source:  # abuse address.  Some RDAP answers name the network but leave the abuse
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_3976_2 line 3976 in _whois_ip()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 3976 in _whois_ip() to detect the mutant
    fail('BOOL_NEGATE_3976_2: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4053_31_< (HIGH) line 4053 in _parse_domain_whois_abuse() ---
# Source:  # _rdap_lookup( $ip ) -> hashref
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (4 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4053_31_< line 4053 in _parse_domain_whois_abuse()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4053 in _parse_domain_whois_abuse() to detect the mutant
    fail('NUM_BOUNDARY_4053_31_<: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4057_30_< (HIGH) line 4057 in _parse_domain_whois_abuse() ---
# Source:  #   preferred over raw WHOIS because it returns structured JSON.
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4057_30_< line 4057 in _parse_domain_whois_abuse()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4057 in _parse_domain_whois_abuse() to detect the mutant
    fail('NUM_BOUNDARY_4057_30_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4201_3 (MEDIUM) line 4201 in _rdap_entity_emails() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4201_3 line 4201 in _rdap_entity_emails()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4201 in _rdap_entity_emails() to detect the mutant
    fail('BOOL_NEGATE_4201_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4257_3 (MEDIUM) line 4257 in _rdap_entity_org() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4257_3 line 4257 in _rdap_entity_org()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4257 in _rdap_entity_org() to detect the mutant
    fail('BOOL_NEGATE_4257_3: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_4262_26_< (HIGH) line 4262 in _rdap_entity_org() ---
# Source:  #   Open a TCP connection to a WHOIS server on port 43, send the query,
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip <= to <
#   Numeric boundary flip <= to >
#   Numeric boundary flip <= to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_4262_26_< line 4262 in _rdap_entity_org()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4262 in _rdap_entity_org() to detect the mutant
    fail('NUM_BOUNDARY_4262_26_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_4522_2 (MEDIUM) line 4522 in _provider_abuse_for_host() ---
# Source:  #
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_4522_2 line 4522 in _provider_abuse_for_host()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator');
    # TODO: exercise line 4522 in _provider_abuse_for_host() to detect the mutant
    fail('BOOL_NEGATE_4522_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_3012_4 line 3012 in _decode_multipart() ---
# Source:  my ($phdr_block, $pbody) = split /\r?\n\r?\n/, $part, 2;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3012_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3189_3 line 3189 in _is_private() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3189_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3223_2 line 3223 in _is_trusted() ---
# Source:  #   $self->{_body_plain} and $self->{_body_html} populated by _split_message().
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3223_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3228_3 line 3228 in _is_trusted() ---
# Source:  # Side effects:
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3228_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3294_2 line 3294 in _extract_and_resolve_urls() ---
# Source:  }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3294_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3585_4 line 3585 in _extract_and_analyse_domains() ---
# Source:  my $reg = _registrable($dom) // $dom;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3585_4: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3731_3 line 3731 in _analyse_domain() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3731_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3793_5 line 3793 in _analyse_domain() ---
# Source:  if ($domain_whois =~ /Registrar:\s*(.+)/i) {
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3793_5: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3800_2 line 3800 in _analyse_domain() ---
# Source:  qr/Abuse Contact Email:\s*(\S+@\S+)/i,
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3800_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3826_3 line 3826 in _analyse_domain() ---
# Source:  if (!$info{expires} && $domain_whois =~ $pat) {
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3826_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_3976_2 line 3976 in _whois_ip() ---
# Source:  # abuse address.  Some RDAP answers name the network but leave the abuse
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_3976_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4201_3 line 4201 in _rdap_entity_emails() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4201_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4257_3 line 4257 in _rdap_entity_org() ---
# Source:  }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator');
# ok($obj->..., 'RETURN_UNDEF_4257_3: add assertion here');

# --- LOW HINT: RETURN_UNDEF_4522_2 line 4522 in _provider_abuse_for_host() ---
# Source:  #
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

# --- SURVIVOR: BOOL_NEGATE_767_2 (MEDIUM) line 767 in _is_ours() ---
# Source:  return 0 unless(defined($ip) && length($ip));
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_767_2 line 767 in _is_ours()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 767 in _is_ours() to detect the mutant
    fail('BOOL_NEGATE_767_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_824_2 (MEDIUM) line 824 in _is_referral() ---
# Source:  return 0 unless(defined($host));
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_824_2 line 824 in _is_referral()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 824 in _is_referral() to detect the mutant
    fail('BOOL_NEGATE_824_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1051_2 (MEDIUM) line 1051 in _descendants() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1051_2 line 1051 in _descendants()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1051 in _descendants() to detect the mutant
    fail('BOOL_NEGATE_1051_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1075_2 (MEDIUM) line 1075 in _text_content() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1075_2 line 1075 in _text_content()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1075 in _text_content() to detect the mutant
    fail('BOOL_NEGATE_1075_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1088_2 (MEDIUM) line 1088 in _clean() ---
# Source:  }
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1088_2 line 1088 in _clean()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1088 in _clean() to detect the mutant
    fail('BOOL_NEGATE_1088_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1092_2 (MEDIUM) line 1092 in _first_line() ---
# Source:  my $error = shift;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1092_2 line 1092 in _first_line()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1092 in _first_line() to detect the mutant
    fail('BOOL_NEGATE_1092_2: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_1100_2 (MEDIUM) line 1100 in _first_line() ---
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_1100_2 line 1100 in _first_line()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC');
    # TODO: exercise line 1100 in _first_line() to detect the mutant
    fail('BOOL_NEGATE_1100_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_767_2 line 767 in _is_ours() ---
# Source:  return 0 unless(defined($ip) && length($ip));
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_767_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_824_2 line 824 in _is_referral() ---
# Source:  return 0 unless(defined($host));
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_824_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1051_2 line 1051 in _descendants() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1051_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1075_2 line 1075 in _text_content() ---
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1075_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1088_2 line 1088 in _clean() ---
# Source:  }
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1088_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1092_2 line 1092 in _first_line() ---
# Source:  my $error = shift;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::DMARC requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::DMARC');
# ok($obj->..., 'RETURN_UNDEF_1092_2: add assertion here');

# --- LOW HINT: RETURN_UNDEF_1100_2 line 1100 in _first_line() ---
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

# --- SURVIVOR: NUM_BOUNDARY_253_47_> (HIGH) line 253 in _facts() ---
# Source:  my $file = $record->{'source_file'} // '';
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip < to >
#   Numeric boundary flip < to <=
#   Numeric boundary flip < to >=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_253_47_> line 253 in _facts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 253 in _facts() to detect the mutant
    fail('NUM_BOUNDARY_253_47_>: replace with real assertion');
}

# --- SURVIVOR: NUM_BOUNDARY_254_47_< (HIGH) line 254 in _facts() ---
# Source:  if(length($file) && !$seen{$file}++) {
# Hint:    Likely missing edge-case test (boundary value)
# Mutations on this line (3 variants — one test should kill all):
#   Numeric boundary flip > to <
#   Numeric boundary flip > to >=
#   Numeric boundary flip > to <=
TODO: {
    local $TODO = 'Complete: NUM_BOUNDARY_254_47_< line 254 in _facts()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 254 in _facts() to detect the mutant
    fail('NUM_BOUNDARY_254_47_<: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_334_2 (MEDIUM) line 334 in _reporter_name() ---
# Source:  $reporter =~ s{\.(?:co|com|net|org|ac|gov|edu)\z}{}i;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_334_2 line 334 in _reporter_name()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::DMARC::XARF requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::DMARC::XARF');
    # TODO: exercise line 334 in _reporter_name() to detect the mutant
    fail('BOOL_NEGATE_334_2: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_334_2 line 334 in _reporter_name() ---
# Source:  $reporter =~ s{\.(?:co|com|net|org|ac|gov|edu)\z}{}i;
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

# --- SURVIVOR: COND_INV_171_2 (MEDIUM) line 171 in build() ---
# Source:  if($args{'preamble'}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_171_2 line 171 in build()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 171 in build() to detect the mutant
    fail('COND_INV_171_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_196_2 (MEDIUM) line 196 in send() ---
# Source:  if(my $var = $args{'dump_env'}) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_196_2 line 196 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 196 in send() to detect the mutant
    fail('COND_INV_196_2: replace with real assertion');
}

# --- SURVIVOR: COND_INV_198_3 (MEDIUM) line 198 in send() ---
# Source:  if(length($path) && open(my $fh, '>', $path)) {
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Invert condition if to unless
TODO: {
    local $TODO = 'Complete: COND_INV_198_3 line 198 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 198 in send() to detect the mutant
    fail('COND_INV_198_3: replace with real assertion');
}

# --- SURVIVOR: BOOL_NEGATE_235_3 (MEDIUM) line 235 in send() ---
# Source:  return 0;
# Hint:    Add tests asserting both true and false outcomes
# Mutations on this line (1 variant):
#   Negate boolean return expression
TODO: {
    local $TODO = 'Complete: BOOL_NEGATE_235_3 line 235 in send()';
    # NOTE: new() called with no arguments as a starting point.
    # If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
    my $obj = new_ok('Email::Abuse::Investigator::Sender');
    # TODO: exercise line 235 in send() to detect the mutant
    fail('BOOL_NEGATE_235_3: replace with real assertion');
}

# --- LOW DIFFICULTY HINTS (comment stubs) ---

# --- LOW HINT: RETURN_UNDEF_235_3 line 235 in send() ---
# Source:  return 0;
# Hint:    Mutation survived, but impact may be minor
# Mutations on this line (1 variant):
#   Replace return expression with undef
# NOTE: new() called with no arguments as a starting point.
# If Email::Abuse::Investigator::Sender requires constructor arguments, add them here.
# my $obj = new_ok('Email::Abuse::Investigator::Sender');
# ok($obj->..., 'RETURN_UNDEF_235_3: add assertion here');

done_testing();
