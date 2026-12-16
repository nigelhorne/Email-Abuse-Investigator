package Email::Abuse::Investigator::Sender;

use 5.010;
use strict;
use warnings;

use Net::SMTP;
use POSIX qw(strftime);

=head1 NAME

Email::Abuse::Investigator::Sender - Build a report message and send it
through an SMTP relay

=head1 VERSION

Version 0.15

=cut

our $VERSION = '0.15';

# Counts the messages built by this process, so that two built within one
# second still differ.
my $sequence = 0;

=head1 SYNOPSIS

	use Email::Abuse::Investigator::Sender;

	my $sender = Email::Abuse::Investigator::Sender->new(
		'from'    => 'abuse@example.org',
		'bcc'     => 'alerts@example.org',
		'timeout' => 15,
	);

	my $message = $sender->build(
		'to'            => 'abuse@example.net',
		'subject'       => 'X-ARF abuse report',
		'content_type'  => [ 'multipart/mixed' ],
		'boundary_name' => 'dmarc_report',
		'x_mailer'      => 'Email::Abuse::Investigator submit_dmarc_report',
		'preamble'      => [ 'This message reports forged email.' ],
		'parts'         => [
			{
				'headers' => [
					'Content-Type: text/plain; charset=UTF-8',
					'Content-Transfer-Encoding: 8bit',
				],
				'body' => $text,
			},
		],
	);

	$sender->send(
		'smtp_host' => 'mail.example.org',
		'smtp_port' => 587,
		'to'        => 'abuse@example.net',
		'message'   => $message,
	) or warn "the report was not sent\n";

=head1 DESCRIPTION

C<submit_abuse_report> and C<submit_dmarc_report> both send reports by e-mail.
The envelopes, the MIME wrapper and the SMTP conversation are the same for
both, so they live here and not in either script: there is one copy to fix
when the mail code changes.

The message carries the headers a mail client needs -- C<Date>, C<From>,
C<To>, C<Subject>, C<Message-ID>, C<MIME-Version>, C<Content-Type> and
C<X-Mailer> -- and one C<X-Report-Monitor> header when a blind copy was asked
for.  Then come the parts the caller gives, each separated by a boundary that
is new for every message, as is the C<Message-ID>.

The envelope sender is the null reverse-path (C<MAIL FROM:E<lt>E<gt>>), as
RFC 6650 s.3 asks, so a report can never bounce back into a mail loop.  The
C<From:> header still says who reports the abuse.  A blind copy travels as an
extra envelope recipient, so the abuse desk never sees the address.

The parts are the caller's business: this class knows nothing about ARF or
X-ARF, so a new report format needs no change here.

=head1 METHODS

=head2 new

	my $sender = Email::Abuse::Investigator::Sender->new(
		'from'    => 'abuse@example.org',
		'bcc'     => 'alerts@example.org',
		'timeout' => 15,
	);

C<from> is the address that reports the abuse.  It is required: a report that
does not say who reports it is not a report.  C<bcc> is an optional address
that gets a copy of every message.  C<timeout> is the SMTP timeout in
seconds, 15 by default.

=head3 API SPECIFICATION

=head4 Input

    {
        from    => { type => 'string', min => 1 },
        bcc     => { type => 'string', optional => 1 },
        timeout => { type => 'integer', optional => 1, min => 0 },
    }

=head4 Output

    { type => 'object', isa => 'Email::Abuse::Investigator::Sender' }

=head3 Messages

=over 4

=item C<Sender-E<gt>new needs a from address>

C<from> was missing or empty.

=back

=head2 build

	my $message = $sender->build(%args);

Returns the bytes of one message, ready for C<send()>.  Every line ends in
CRLF.  The arguments are:

	to             the recipient address; required
	subject        the Subject: header; required
	parts          an arrayref of parts; required
	content_type   an arrayref: the MIME type, then its parameters
	               (default: ['multipart/mixed'])
	boundary_name  the word the boundary starts with (default: abuse_report)
	x_mailer       the value of the X-Mailer header
	preamble       an arrayref of lines that a client without MIME support sees

Each part is a hashref with C<headers>, an arrayref of header lines, and
C<body>, the text of the part.  The body is used as given, so a caller that
needs CRLF in it must put it there.

=head3 API SPECIFICATION

=head4 Input

    {
        to            => { type => 'string', min => 1 },
        subject       => { type => 'string', optional => 1 },
        parts         => { type => 'arrayref', element_type => 'hashref' },
        content_type  => { type => 'arrayref', optional => 1 },
        boundary_name => { type => 'string', optional => 1 },
        x_mailer      => { type => 'string', optional => 1 },
        preamble      => { type => 'arrayref', optional => 1 },
    }

=head4 Output

    { type => 'string' }

=head2 send

	my $ok = $sender->send(%args);

Sends one message.  The arguments are C<smtp_host>, C<smtp_port>, C<to> and
C<message>.  An optional C<dump_env> names an environment variable that, when
set, holds a path to which the message is also written; it is a developer aid.

Returns true when the relay accepted the message, false otherwise.  The
reason is printed on standard error, so the caller can go on to the next
recipient.

=head3 Messages

These are printed on standard error.  None is fatal.

=over 4

=item C<SMTP connect to HOST:PORT failed: ...>

The relay could not be reached.

=item C<SMTP error sending to ADDRESS: ...>

The relay refused a step of the conversation.

=item C<MIME message written to PATH>

C<dump_env> named a set environment variable.

=back

=head3 API SPECIFICATION

=head4 Input

    {
        smtp_host => { type => 'string', min => 1 },
        smtp_port => { type => 'integer', min => 1 },
        to        => { type => 'string', min => 1 },
        message   => { type => 'string' },
        dump_env  => { type => 'string', optional => 1 },
    }

=head4 Output

    { type => 'boolean' }

=cut

sub new {
	my $class = shift;
	my (%args) = @_;

	die 'Sender->new needs a from address'
		unless(defined($args{'from'}) && length($args{'from'}));

	return bless {
		'from'    => $args{'from'},
		'bcc'     => $args{'bcc'} // '',
		'timeout' => $args{'timeout'} // 15,
	}, $class;
}

sub build {
	my ($self, %args) = @_;

	my $to      = $args{'to'};
	my $subject = $args{'subject'} // '';
	my @type    = @{ $args{'content_type'} // [ 'multipart/mixed' ] };
	my @parts   = @{ $args{'parts'} // [] };
	my $prefix  = $args{'boundary_name'} // 'abuse_report';

	# The boundary must not appear in any part, so it is long and unusual.
	my $stamp    = strftime('%Y%m%d%H%M%S', gmtime);
	my $unique   = sprintf('%d.%d.%08x', $$, ++$sequence, int(rand(0xffffffff)));
	my $boundary = sprintf('%s_%s_%s', $prefix, $stamp, $unique);

	(my $host = $self->{'from'}) =~ s/.*\@//;

	my @msg;
	push @msg, 'Date: ' . strftime('%a, %d %b %Y %H:%M:%S +0000', gmtime);
	push @msg, 'From: ' . $self->{'from'};
	push @msg, 'To: ' . $to;
	push @msg, 'Subject: ' . $subject;
	push @msg, 'Message-ID: ' . sprintf('<%s.%s@%s>', $stamp, $unique, $host);
	push @msg, 'MIME-Version: 1.0';
	push @msg, 'Content-Type: ' . shift(@type) . ';';
	push @msg, "    $_;" foreach(@type);
	push @msg, sprintf('    boundary="%s"', $boundary);
	push @msg, 'X-Mailer: ' . ($args{'x_mailer'} // 'Email::Abuse::Investigator');
	push @msg, 'X-Report-Monitor: ' . $self->{'bcc'} if(length($self->{'bcc'}));
	push @msg, '';

	if($args{'preamble'}) {
		push @msg, @{ $args{'preamble'} };
		push @msg, '';
	}

	foreach my $part (@parts) {
		push @msg, '--' . $boundary;
		push @msg, @{ $part->{'headers'} // [] };
		push @msg, '';
		push @msg, $part->{'body'} // '';
	}

	push @msg, '--' . $boundary . '--';
	push @msg, '';

	return join("\r\n", @msg);
}

sub send {
	my ($self, %args) = @_;

	my $to   = $args{'to'};
	my $mail = $args{'message'} // '';

	# Developer aid: a path in the named variable gets a copy of the message.
	if(my $var = $args{'dump_env'}) {
		my $path = $ENV{$var} // '';
		if(length($path) && open(my $fh, '>', $path)) {
			print {$fh} $mail;
			close($fh);
			warn "MIME message written to $path\n";
		}
	}

	my $smtp = eval {
		Net::SMTP->new(
			$args{'smtp_host'},
			'Port'    => $args{'smtp_port'},
			'Timeout' => $self->{'timeout'},
		);
	};
	unless($smtp) {
		my $why = $@ || 'no reason given';
		$why =~ s/\s+\z//;
		warn "SMTP connect to $args{'smtp_host'}:$args{'smtp_port'} failed: $why\n";
		return 0;
	}

	my $ok = eval {
		# Null reverse-path per RFC 6650 s.3: a report must not bounce.
		$smtp->mail('') or die "MAIL FROM failed\n";
		$smtp->to($to)  or die "RCPT TO failed\n";
		$smtp->to($self->{'bcc'}) or die "RCPT TO (bcc) failed\n"
			if(length($self->{'bcc'}));
		$smtp->data()          or die "DATA failed\n";
		$smtp->datasend($mail) or die "datasend failed\n";
		$smtp->dataend()       or die "dataend failed\n";
		$smtp->quit();
		1;
	};
	unless($ok) {
		my $why = $@ || 'unknown SMTP error';
		$why =~ s/\s+\z//;
		warn "SMTP error sending to $to: $why\n";
		return 0;
	}

	return 1;
}

=head1 AUTHOR

Nigel Horne, C<< <njh at bandsman.co.uk> >>

=head1 SEE ALSO

L<Email::Abuse::Investigator>

RFC 6650 -- Creation and Use of Email Feedback Reports:
L<https://datatracker.ietf.org/doc/html/rfc6650>

=head1 LICENCE AND COPYRIGHT

Copyright 2026 Nigel Horne.

This program is released under the GNU General Public License, version 2
(gpl_2), as in the F<LICENSE> file.

=cut

1;
