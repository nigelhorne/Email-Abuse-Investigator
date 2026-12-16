package Email::Abuse::Investigator::Whois;

use strict;
use warnings;

use Carp qw(croak);

use Email::Abuse::Investigator;

# This class is a subclass so that it may use the two network seams its parent
# marks :Protected.  It adds no network code of its own: one WHOIS/RDAP path
# stays in one place.
our @ISA = ('Email::Abuse::Investigator');

=head1 NAME

Email::Abuse::Investigator::Whois - Look up the owner and abuse contact of an
IP address

=head1 VERSION

Version 0.15

=cut

our $VERSION = '0.15';

=head1 SYNOPSIS

	use Email::Abuse::Investigator::Whois;

	my $whois = Email::Abuse::Investigator::Whois->new(timeout => 10);

	my $owner = $whois->lookup_ip('64.227.112.18');
	printf "owner %s, report to %s\n", $owner->{org}, $owner->{abuse};

	my $provider = $whois->provider_for_host('digitalocean.com');
	printf "use the form at %s\n", $provider->{form} if $provider->{form};

=head1 DESCRIPTION

This class answers one question about one address: who owns it, and where does
an abuse report go?

It uses the reverse-DNS, RDAP and WHOIS code that L<Email::Abuse::Investigator>
already has, without copying it.  The parent class marks C<_reverse_dns()> and
C<_whois_ip()> as C<:Protected>, which is exactly what a subclass may call.

The class makes network calls when C<lookup_ip()> runs.  Nothing is looked up
until then, so C<new()> is safe on a machine with no network.

=head1 METHODS

=head2 new()

	my $whois = Email::Abuse::Investigator::Whois->new(timeout => 10);

Takes the same options as C<Email::Abuse::Investigator-E<gt>new()>.  The one
that matters here is C<timeout>, the number of seconds to wait on one network
call.  It defaults to 10.

=head3 Returns

A blessed C<Email::Abuse::Investigator::Whois> object.  No network call is made.

=head3 API SPECIFICATION

=head4 Input

    {
        timeout        => { type => 'integer', optional => 1, min => 0 },
        trusted_relays => { type => 'arrayref', element_type => 'string', optional => 1 },
        verbose        => { type => 'boolean', optional => 1 },
    }

=head4 Output

    { type => 'object', isa => 'Email::Abuse::Investigator::Whois' }

=cut

# new() is inherited: the parent blesses into the calling class.

=head2 lookup_ip()

	my $owner = $whois->lookup_ip('64.227.112.18');

Finds the reverse-DNS name, the organisation name, the abuse contact and the
country code for one address.

=head3 Arguments

=over 4

=item C<$ip> (string, required)

An IPv4 or IPv6 address.  An empty address is refused.

=back

=head3 Returns

A hashref with these keys.  A key whose value the lookup could not find holds an
empty string, never C<undef>:

	ip       the address that was asked about
	rdns     the reverse-DNS name
	org      the organisation that owns the address
	abuse    the abuse contact e-mail address
	country  the two-letter country code

When RDAP and WHOIS both fail, all four looked-up keys are empty strings.

=head3 Side Effects

One reverse-DNS query, then one RDAP query or one WHOIS session.  Results may be
cached by the parent class for one hour.

=head3 Notes

C<abuse> is an e-mail address only.  Some owners publish a web form instead;
C<provider_for_host()> says so.

=head3 Messages

=over 4

=item C<lookup_ip() needs an address>

The address was undefined or empty.

=back

=head3 API SPECIFICATION

=head4 Input

    { ip => { type => 'string', min => 1, position => 0 } }

=head4 Output

    {
        type => 'hashref',
        keys => {
            ip      => { type => 'string' },
            rdns    => { type => 'string' },
            org     => { type => 'string' },
            abuse   => { type => 'string' },
            country => { type => 'string' },
        },
    }

=cut

sub lookup_ip {
	my ($self, $ip) = @_;

	croak('lookup_ip() needs an address') unless(defined($ip) && length($ip));

	my $rdns = $self->_reverse_dns($ip) // '';
	my $info = $self->_whois_ip($ip) || {};

	return {
		'ip'      => $ip,
		'rdns'    => $rdns,
		'org'     => $info->{'org'} // '',
		'abuse'   => $info->{'abuse'} // '',
		'country' => $info->{'country'} // '',
	};
}

=head2 provider_for_host()

	my $entry = $whois->provider_for_host('digitalocean.com');

Looks a hostname up in the provider table that
C<Email::Abuse::Investigator> keeps, so that callers learn the web form, the
alternative to e-mail, without a parsed message.

=head3 Arguments

=over 4

=item C<$host> (string, required)

A hostname or domain.  An empty host is refused.  Subdomains are stripped from
the left until an entry matches, so C<exitfed.wixsite.com> finds the
C<wixsite.com> entry.

=back

=head3 Returns

The provider entry as a hashref, with whichever of C<name>, C<email>, C<form>,
C<note>, C<form_paste> and C<form_upload> the entry has.  C<name> is the
owner's company name, which is worth more than a WHOIS network name such as
C<DIGITALOCEAN-157-230-0-0>.  C<undef> when no entry matches.

=head3 Side Effects

None.  The table is in memory.

=head3 Messages

=over 4

=item C<provider_for_host() needs a hostname>

The host was undefined or empty.

=back

=head3 API SPECIFICATION

=head4 Input

    { host => { type => 'string', min => 1, position => 0 } }

=head4 Output

    { type => 'hashref', optional => 1 }

=cut

sub provider_for_host {
	my ($self, $host) = @_;

	croak('provider_for_host() needs a hostname') unless(defined($host) && length($host));

	return $self->provider_abuse_for_host($host);
}

=head1 SEE ALSO

L<Email::Abuse::Investigator>, L<Email::Abuse::Investigator::DMARC>

=head1 AUTHOR

Nigel Horne, C<< <njh at bandsman.co.uk> >>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Nigel Horne.

This program is released under the GNU General Public License, version 2
(gpl_2), as in the F<LICENSE> file.

=cut

1;
