package Email::Abuse::Investigator::DMARC;

use strict;
use warnings;
use autodie qw(:all);

use Carp qw(croak);
use File::Basename qw(basename);
use Params::Get;
use Params::Validate::Strict 0.34;
use Readonly;
use XML::PP;

BEGIN { $Sub::Private::config{mode} = 'enforce' }
use Sub::Private;

=head1 NAME

Email::Abuse::Investigator::DMARC - Read DMARC aggregate reports and list the
addresses that sent mail for a domain

=head1 VERSION

Version 0.15

=cut

our $VERSION = '0.15';

=head1 SYNOPSIS

	use Email::Abuse::Investigator::DMARC;

	my $dmarc = Email::Abuse::Investigator::DMARC->new(
		ours => [ '192.0.2.10', '192.0.2.11' ],
	);

	$dmarc->parse_report('/home/me/dmarc-archive/report.xml');

	foreach my $record ($dmarc->records()) {
		printf "%s sent %d message(s) for %s, dkim=%s spf=%s\n",
			$record->{source_ip}, $record->{count}, $record->{domain},
			$record->{dkim}, $record->{spf};
	}

	# Only the records that are neither mine nor proven to pass
	foreach my $bad ($dmarc->forgeries()) {
		printf "forgery: %s, %d message(s)\n", $bad->{source_ip}, $bad->{count};
	}

=head1 DESCRIPTION

This class reads DMARC aggregate reports, the XML files that mailbox
providers send when somebody uses your domain.  It turns each report into a
flat list of records, so a caller can then find the addresses that are not
yours and report them.

One report holds one or more records.  A record says which address sent how
many messages, and how DKIM and SPF judged them.  The class keeps the
per-report fields (reporter, period, published policy) on every record, so a
caller never has to look in two places.

The class does no network I/O.  It reads local files or XML text only.

It also says which records are forgeries.  A record is a forgery when its
source address is not one of yours and neither DKIM nor SPF passed.  Your own
mail that failed is a configuration problem, and mail from an address that
nobody knows but that passed is a question to look at, not abuse; the class
keeps all three apart.

Steps 1 and 2 of F<docs/DMARC.md> are built: reading reports, and the forgery
rules.  Abuse-contact lookup and X-ARF output come later.

=cut

# A report that is larger than this is not a report, it is a mistake.
Readonly::Scalar my $MAX_FILE_BYTES => 5 * 1024 * 1024;

# Largest XML text accepted, after decompression if that ever applies.
Readonly::Scalar my $MAX_XML_BYTES => 5 * 1024 * 1024;

# The policy tags every record carries.  A missing tag is an empty string.
Readonly::Array my @POLICY_TAGS => qw(p sp pct adkim aspf);

# Seconds to wait on a network call.  Step 1 makes none; the option is kept so
# that callers do not have to change when the WHOIS lookup arrives.
Readonly::Scalar my $DEFAULT_TIMEOUT => 10;

# Values the class passes through unchanged, as empty strings, when a report
# leaves them out.  Yahoo reports have no sp tag, for example.
Readonly::Scalar my $EMPTY => '';

# The one result that means a check passed
Readonly::Scalar my $PASS => 'pass';

=head1 METHODS

=head2 new

	my $dmarc = Email::Abuse::Investigator::DMARC->new(
		ours => [ '192.0.2.10' ],
	);

Makes a new, empty DMARC reader.  It holds no records until C<parse_report()>
is called.

=head3 Arguments

=over 4

=item C<ours> (arrayref of strings, required)

The addresses that send mail for your domains.  A later step uses this list to
tell your own mail from a forgery, and a wrong guess there would call your own
mail abuse, so the list is required even though step 1 does not read it.

An empty list is refused.

=item C<timeout> (integer, default 10)

Seconds to wait on one network call.  Step 1 makes no network calls.  The
option exists so that callers need no change when the WHOIS lookup arrives.

=back

=head3 Returns

A blessed C<Email::Abuse::Investigator::DMARC> object.

=head3 Side Effects

None.  No file is opened and no network call is made.

=cut

sub new {
	my $class = shift;

	my $params = Params::Validate::Strict::validate_strict({
		'args' => Params::Get::get_params(undef, \@_) || {},
		'schema' => {
			# Optional here only so that the missing list gets the message
			# below, which says why the list is needed.
			'ours' => {
				'type'         => 'arrayref',
				'element_type' => 'string',
				'optional'     => 1,
			},
			'timeout' => {
				'type'     => 'integer',
				'optional' => 1,
				'min'      => 0,
			},
		},
	});

	croak('ours is required: give the addresses that send mail for your domains')
		unless(defined($params->{'ours'}) && @{ $params->{'ours'} });

	foreach my $address (@{ $params->{'ours'} }) {
		croak('ours holds an empty address') unless(length($address));
	}

	return bless {
		'ours'     => [ map { lc($_) } @{ $params->{'ours'} } ],
		'timeout'  => $params->{'timeout'} // $DEFAULT_TIMEOUT,
		'_records' => [],
		'_files'   => [],
	}, $class;
}

=head2 parse_report

	$dmarc->parse_report('/home/me/dmarc-archive/report.xml');
	$dmarc->parse_report(\$xml_text);
	$dmarc->parse_report($xml_text);

Reads one DMARC aggregate report and adds its records to the object.

Call it again to read more reports: records from every report are kept, in
the order the reports were read, and in document order within one report.

=head3 Arguments

=over 4

=item C<source> (string or scalar reference, required)

One of three things:

=over 8

=item * a file name, or the XML text itself

A plain string that has no C<< < >> and no newline is taken as a file name.
Anything else is taken as XML text.

=item * a scalar reference to XML text

=back

=back

=head3 Returns

The object itself, so calls can be chained.

=head3 Side Effects

Reads one file when a file name is given.  Makes no network call.

=head3 Notes

=over 4

=item *

A report that is not XML, or whose root element is not C<feedback>, is
refused with C<not a DMARC report>.  A report with no records is accepted:
a quiet day still produces a report.

=item *

A missing or empty C<source> is refused.  A file that cannot be read is
refused, and the message names the file.

=item *

Files larger than 5 MB, and XML text larger than 5 MB, are refused.

=back

=cut

sub parse_report {
	my $self = shift;

	# Say what is missing here: Params::Get's own complaint is about its
	# calling convention, not about the report a caller wanted to read.
	croak('parse_report() needs a file name or XML text') unless(@_);

	my $args = Params::Get::get_params('source', \@_);
	my $source = $args->{'source'};

	croak('parse_report() needs a file name or XML text') unless defined $source;
	croak('parse_report() needs a string or a scalar reference, not another kind of reference')
		if(ref($source) && ref($source) ne 'SCALAR');

	my $xml;
	my $file = $EMPTY;
	if(ref($source) eq 'SCALAR') {
		$xml = $$source;
	} elsif($source =~ /[\n<]/) {
		$xml = $source;
	} else {
		$file = $source;
		$xml = $self->_read_file($file);
	}

	croak('parse_report() needs XML text, or a file that holds XML')
		unless(defined($xml) && $xml =~ /\S/);

	my $doc = $self->_parse_xml($xml, $file);
	$self->_add_report($doc, $file);

	return $self;
}

=head2 records

	my @records = $dmarc->records();

Returns every record read so far, as a list of hashrefs.

Each hashref has these keys:

	reporter      org_name of the reporter, or its e-mail when org_name is empty
	report_id     the reporter's id for the report
	domain        the domain the report is about
	begin         start of the period, as a UNIX time (0 when missing)
	end           end of the period, as a UNIX time (0 when missing)
	policy        hashref with keys p, sp, pct, adkim and aspf
	source_ip     the address that sent the mail
	count         how many messages came from that address (0 when missing)
	disposition   what the policy asked for: none, quarantine or reject
	dkim          pass, fail and so on, as the policy saw it
	spf           pass, fail and so on, as the policy saw it
	header_from   the From domain of the messages
	dkim_auth     arrayref of { domain, selector, result }
	spf_auth      arrayref of { domain, result }
	source_file   the file the record came from, or an empty string

A tag the report leaves out is an empty string, never C<undef>, so report code
can print it without a warning.  C<pct> is a number when the report gives one.
C<begin>, C<end> and C<count> are 0 when the report gives no value.

C<dkim_auth> and C<spf_auth> are arrayrefs because a record may carry more
than one result.  They are empty arrayrefs when the report carries none.

=head3 Arguments

None.

=head3 Returns

A list of hashrefs, empty before the first C<parse_report()> call.

=head3 Side Effects

None.

=cut

sub records {
	my $self = $_[0];

	return @{ $self->{'_records'} };
}

=head2 classification

	my $class = $dmarc->classification($record);

Says what one record is.  The answer is one of these four words:

=over 4

=item C<ours>

The source address is in C<ours>, and DKIM or SPF passed.  This is my own
mail, sent properly.

=item C<forgery>

The source address is not in C<ours>, and neither DKIM nor SPF passed.

=item C<unknown>

The source address is not in C<ours>, but DKIM or SPF passed.  Something
passes DMARC for my domain and I do not know what it is.  Look at it by hand:
it is not proven abuse.

A record with no source address is also C<unknown>.  There is no address to
report, so it cannot be a forgery.

=item C<own_failure>

The source address is in C<ours>, and neither DKIM nor SPF passed.  My own
mail, failing.  That is a configuration problem to fix, not abuse to report.

=back

An address counts as mine only when it matches an entry in C<ours> exactly.
A CIDR block or a range is not matched in this step.

=head3 Arguments

=over 4

=item C<record> (hashref, required)

One record, as C<records()> returns them.  A record with missing keys is
treated as if those keys held an empty string, so a report from a new
reporter cannot make the check die.

=back

=head3 Returns

One of C<ours>, C<forgery>, C<unknown> or C<own_failure>.

=head3 Side Effects

None.

=cut

sub classification {
	my $self = shift;
	my $record = shift;

	croak('classification() needs one record, as records() returns them')
		unless(ref($record) eq 'HASH');

	my $ip = $record->{'source_ip'} // $EMPTY;

	# No address means no one to blame
	return 'unknown' unless(length($ip));

	my $passed = ($record->{'dkim'} // $EMPTY) eq $PASS
		|| ($record->{'spf'} // $EMPTY) eq $PASS;

	if($self->_is_ours($ip)) {
		return $passed ? 'ours' : 'own_failure';
	}

	return $passed ? 'unknown' : 'forgery';
}

=head2 forgeries

	my @bad = $dmarc->forgeries();

Every record that C<classification()> calls a forgery.  These are the records
worth an abuse report: an address that is not mine, sending mail for my domain,
with both checks failing.

There is one entry per record, as hashrefs with the same keys that
C<records()> returns.  An address that forged in three reports appears three
times, because step 3 groups records by abuse contact.

=head3 Arguments

None.

=head3 Returns

A list of hashrefs, in the order the reports were read.  Empty when no record
is a forgery.

=head3 Side Effects

None.  C<parse_report()> must have been called first.

=cut

sub forgeries {
	my $self = $_[0];

	return grep { $self->classification($_) eq 'forgery' } $self->records();
}

=head2 unknown_senders

	my @look = $dmarc->unknown_senders();

Every record from an address that is not mine, where DKIM or SPF passed.  The
DMARC check says these are not abuse, but I do not know who sends them, so they
need a person to look at them.  A record with no source address is included.

=head3 Arguments

None.

=head3 Returns

A list of hashrefs, in the order the reports were read.

=head3 Side Effects

None.

=cut

sub unknown_senders {
	my $self = $_[0];

	return grep { $self->classification($_) eq 'unknown' } $self->records();
}

=head2 own_failures

	my @broken = $dmarc->own_failures();

Every record from one of my addresses where both DKIM and SPF failed.  This is
my own mail, sent badly: a key, a selector or an SPF record needs a fix.  It is
not abuse, and no abuse desk should be told about it.

=head3 Arguments

None.

=head3 Returns

A list of hashrefs, in the order the reports were read.

=head3 Side Effects

None.

=cut

sub own_failures {
	my $self = $_[0];

	return grep { $self->classification($_) eq 'own_failure' } $self->records();
}

# Is this address one of the addresses that send my mail?
sub _is_ours :Private {
	my ($self, $ip) = @_;

	return 0 unless(defined($ip) && length($ip));

	my $want = lc($ip);
	foreach my $mine (@{ $self->{'ours'} }) {
		return 1 if($mine eq $want);
	}

	return 0;
}

# -----------------------------------------------------------------------
# Reading and parsing
# -----------------------------------------------------------------------

# Read one report file.  autodie turns a failed open into an exception, so the
# size test comes first: it gives a message a person can act on.
sub _read_file :Private {
	my ($self, $path) = @_;

	croak("Cannot read $path: it is not a plain file") unless(-f $path);
	croak("Cannot read $path: it is not readable") unless(-r $path);

	my $size = -s $path;
	croak("Cannot read $path: too large to be a report ($size bytes)")
		if(defined($size) && $size > $MAX_FILE_BYTES);

	open(my $fh, '<', $path);
	local $/;
	my $xml = <$fh>;
	close($fh);

	croak("Cannot read $path: the file is empty") unless(defined($xml) && $xml =~ /\S/);

	return $xml;
}

# Turn XML text into a tree.  XML::PP gives back the root element; the callers
# below expect a node with children, so the root is wrapped.
sub _parse_xml :Private {
	my ($self, $xml, $file) = @_;

	my $where = length($file) ? $file : 'the text';

	croak("$where is too large to be a report")
		if(length($xml) > $MAX_XML_BYTES);

	# A DMARC report is a <feedback> document.  Saying so is clearer than
	# letting the XML parser complain about a CSV or a mail.
	croak("$where is not a DMARC report: no feedback element")
		unless($xml =~ /<(?:[A-Za-z_][\w.-]*:)?feedback[\s\/>]/);

	# XML::PP writes its complaints to STDERR and then returns what it managed
	# to read, so STDERR is held in a string for the length of the parse: a
	# report with a mismatched closing tag is not a report.
	my $warnings = $EMPTY;
	my $root;
	{
		# A local glob gives a fresh handle, so the real STDERR comes back
		# when this block ends, even if the parse throws.
		local *STDERR;
		open(STDERR, '>', \$warnings);
		$root = eval { XML::PP->new()->parse($xml) };
		my $error = $@;
		croak("$where is not a DMARC report: ", _first_line($error)) if($error);
	}

	croak("$where is not a DMARC report: the XML is broken (", _first_line($warnings), ')')
		if($warnings =~ /Parsing Error/);
	croak("$where is not a DMARC report: the root element is not feedback")
		unless(ref($root) eq 'HASH' && ($root->{'name'} // $EMPTY) eq 'feedback');

	return { 'children' => [ $root ] };
}

# Every element below $node, in document order, with the given local name.
# Reporters differ in whether they use a namespace prefix, so the prefix is
# not part of the match.
sub _descendants :Private {
	my ($node, $name) = @_;

	my @found;
	foreach my $child (@{ $node->{'children'} || [] }) {
		next unless(defined($child->{'name'}));
		push @found, $child if($child->{'name'} eq $name);
		push @found, _descendants($child, $name);
	}

	return @found;
}

# The first non-empty text under a named descendant.  A reporter that repeats
# an element would otherwise make the joined text look like one value.
sub _text_in :Private {
	my ($node, $name) = @_;

	return $EMPTY unless($node);

	foreach my $found (_descendants($node, $name)) {
		my $text = _clean(_text_content($found));
		return $text if(length($text));
	}

	return $EMPTY;
}

# All the text under a node, joined.
sub _text_content {
	my $node = shift;

	return join($EMPTY, map {
		defined($_->{'name'}) ? _text_content($_) : ($_->{'text'} // $EMPTY)
	} @{ $node->{'children'} || [] });
}

# Text from a report is somebody else's text: control characters in it must
# not reach a terminal or a mail.
sub _clean {
	my $text = shift;

	return $EMPTY unless defined $text;

	$text =~ s/\A\s+//;
	$text =~ s/\s+\z//;
	$text =~ s/[\x00-\x1f\x7f]//g;

	return $text;
}

# The first line of an exception, for a one-line message.
sub _first_line {
	my $error = shift;

	return $EMPTY unless defined $error;

	my ($line) = split(/\n/, $error);

	return $line // $EMPTY;
}

# A number from a tag, or 0 when the tag is missing or is not a number.
sub _number_at {
	my ($node, $name) = @_;

	my $text = _text_in($node, $name);
	return 0 unless($text =~ /\A\d+\z/);

	return 0 + $text;
}

# Build the records for one parsed report and store them.
sub _add_report :Private {
	my ($self, $doc, $file) = @_;

	my ($meta) = _descendants($doc, 'report_metadata');
	my ($policy) = _descendants($doc, 'policy_published');
	my ($range) = $meta ? _descendants($meta, 'date_range') : ();

	my $reporter = $meta ? _text_in($meta, 'org_name') : $EMPTY;
	$reporter = _text_in($meta, 'email') if($meta && !length($reporter));

	my %published = map { $_ => _text_in($policy, $_) } @POLICY_TAGS;
	$published{'pct'} = _number_at($policy, 'pct') if($published{'pct'} =~ /\A\d+\z/);

	my %report = (
		'reporter'    => $reporter,
		'report_id'   => $meta ? _text_in($meta, 'report_id') : $EMPTY,
		'domain'      => _text_in($policy, 'domain'),
		'begin'       => _number_at($range, 'begin'),
		'end'         => _number_at($range, 'end'),
		'policy'      => \%published,
		'source_file' => $file,
	);

	push @{ $self->{'_files'} }, $file if(length($file));

	foreach my $record (_descendants($doc, 'record')) {
		push @{ $self->{'_records'} }, {
			%report,
			%{ _record_fields($record) },
		};
	}

	return;
}

# The fields that belong to one record, not to the report as a whole.
sub _record_fields {
	my $record = shift;

	my ($row) = _descendants($record, 'row');
	my ($evaluated) = $row ? _descendants($row, 'policy_evaluated') : ();
	my ($identifiers) = _descendants($record, 'identifiers');
	my ($auth) = _descendants($record, 'auth_results');

	return {
		'source_ip'   => $row ? _text_in($row, 'source_ip') : $EMPTY,
		'count'       => $row ? _number_at($row, 'count') : 0,
		'disposition' => _text_in($evaluated, 'disposition'),
		'dkim'        => _text_in($evaluated, 'dkim'),
		'spf'         => _text_in($evaluated, 'spf'),
		'header_from' => _text_in($identifiers, 'header_from'),
		'dkim_auth'   => [ _auth_results($auth, 'dkim', qw(domain selector result)) ],
		'spf_auth'    => [ _auth_results($auth, 'spf', qw(domain result)) ],
	};
}

# One entry per result of the given kind.  The keys differ between dkim and
# spf, so they are passed in.
sub _auth_results {
	my ($auth, $kind, @keys) = @_;

	return unless($auth);

	my @results;
	foreach my $found (_descendants($auth, $kind)) {
		my %entry;
		foreach my $key (@keys) {
			$entry{$key} = _text_in($found, $key);
		}
		push @results, \%entry;
	}

	return @results;
}

=head1 DIAGNOSTICS

=over 4

=item C<ours is required: give the addresses that send mail for your domains>

C<new()> was called without C<ours>.  The class cannot tell your mail from a
forgery without that list.

=item C<ours holds an empty address>

The C<ours> list holds an empty string.

=item C<parse_report() needs a file name or XML text>

C<parse_report()> was called with nothing, or with C<undef>.

=item C<Cannot read ...>

The file is missing, is a directory, is not readable, is empty, or is larger
than 5 MB.  The message names the file and the reason.

=item C<... is not a DMARC report>

The text has no C<feedback> element, is not valid XML, or has a different root
element.

=item C<classification() needs one record, as records() returns them>

C<classification()> was given something that is not a hashref, or was given
nothing.

=back

=head1 SEE ALSO

L<Email::Abuse::Investigator>, L<XML::PP>

=head1 AUTHOR

Nigel Horne, C<< <njh at bandsman.co.uk> >>

=head1 LICENSE AND COPYRIGHT

Copyright 2026 Nigel Horne.

This program is free software; you can redistribute it and/or modify it
under the same terms as Perl itself.

=cut

1;
