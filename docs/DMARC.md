# Design: ingest DMARC reports

Status: steps 1, 2, 3, 4 and 5 are built (`lib/Email/Abuse/Investigator/DMARC.pm`
with `new()`, `parse_report()`, `records()`, `classification()`, `forgeries()`,
`unknown_senders()`, `own_failures()`, `abuse_groups()` and `xarf()`, plus
`lib/Email/Abuse/Investigator/Whois.pm`,
`lib/Email/Abuse/Investigator/DMARC/XARF.pm` and `bin/dmarc_abuse`). The cron
hook is built too, in `Mail-Send-DKIM`'s `dmarc-weekly.sh`.
Written 14 Dec 2026.

The WHOIS move is done as an adapter, not a move: `...::Whois` is a subclass of
`Email::Abuse::Investigator` that calls the parent's `:Protected` seams, so the
network code still lives in one file. A real move can follow when a third
caller appears.

Step 1 uses `XML::PP` as a hard requirement, not the optional parser described
below. `XML::PP` is pure Perl, so it installs everywhere, and one parser means
one set of behaviour to test.

## Why

`Mail::Send::DKIM`'s `bin/dmarc-report.pl` reads DMARC aggregate reports and
prints a summary. That summary is for a person. It does not find the abuse
contact for a forger, and it does not write a report to send.

`Email::Abuse::Investigator` already knows how to find abuse contacts for an
IP address and how to write the text an abuse desk needs. DMARC reports say
which addresses forged a domain. So the two halves fit together:

    DMARC report (XML) -> which IPs forged us -> who owns each IP
                       -> abuse report text + X-ARF attachments

The first real case was `bandsman.co.uk` on 12 Dec 2026: 23 forged messages
from 8 addresses, 6 of them at DigitalOcean. The abuse text and X-ARF files
were made by hand. This design makes the program do that work.

## Non-goals

- Do not sign or send mail. The program writes files; the user sends them.
- Do not replace `dmarc-report.pl`. That tool stays the daily human summary.
- Do not parse raw email. DMARC reports are XML, not RFC 2822.

## Where the code goes

A new module in this distribution:

    lib/Email/Abuse/Investigator/DMARC.pm

It is a separate class, not new methods on `Investigator.pm`. That file is
already 5010 lines, and a DMARC report is not an email message. The class
reuses `%PROVIDER_ABUSE` and the WHOIS code; it does not reuse `parse_email()`.

New CLI:

    bin/dmarc_abuse

Dependencies: `XML::LibXML` if present, else `XML::PP` (the fallback
`dmarc-report.pl` already uses). `IO::Uncompress::Gunzip` and
`IO::Uncompress::Unzip` are core, and they unpack `.xml.gz` and `.zip` reports.
No extra requirement is needed.

## Data model

`parse_report()` returns a list of records. Each record is a hashref:

    {
        reporter     => 'google.com',
        report_id    => '13379040774448370744',
        domain       => 'bandsman.co.uk',
        begin        => 1797033600,
        end          => 1797119999,
        policy       => { p => 'quarantine', sp => '', pct => 100, adkim => 'r', aspf => 'r' },
        source_ip    => '64.227.112.18',
        count        => 6,
        disposition  => 'quarantine',
        dkim         => 'fail',
        spf          => 'fail',
        header_from  => 'bandsman.co.uk',
        dkim_auth    => [ { domain => 'bandsman.co.uk', selector => '202611', result => 'pass' } ],
        spf_auth     => [ { domain => 'bandsman.co.uk', result => 'pass' } ],
        source_file  => '/home/njh/dmarc-archive/google.com!bandsman.co.uk!...xml',
    }

Missing tags become empty strings, never `undef`, so report code does not
warn. Yahoo reports have no `sp` tag and no `version` tag; the parser must
accept both.

## Public methods

    my $dmarc = Email::Abuse::Investigator::DMARC->new(
        ours    => [ '67.205.23.146', '34.201.186.177' ],  # required
        timeout => 10,
    );

    $dmarc->parse_report($path_or_xml);   # one file, or one string
    my @records = $dmarc->records();      # every record, all files
    my $kind    = $dmarc->classification($record);   # ours|forgery|unknown|own_failure
    my @bad     = $dmarc->forgeries();    # records not from `ours` that failed DMARC
    my @look    = $dmarc->unknown_senders();         # not mine, but DMARC passed
    my @broken  = $dmarc->own_failures();            # mine, and DMARC failed
    my @groups  = $dmarc->abuse_groups(); # grouped by abuse contact
    my $text    = $dmarc->report();       # human summary, like dmarc-report.pl
    my @files   = $dmarc->xarf(           # writes JSON files, returns paths
        dir     => '/home/njh/dmarc-abuse/2026-12-12',
        contact => 'alerts@bandsman.co.uk',
        format  => 'v3',
    );

Rules:

- `ours` is required. Without it, the class croaks. A check that guesses which
  addresses are mine can call my own mail a forgery.
- A record is a **forgery** when its `source_ip` is not in `ours` and
  `dkim` or `spf` is `fail`.
- A record is **unknown** when its IP is not in `ours` but DMARC passed. Report
  it for review; do not send an abuse report.
- A record from `ours` that failed is **my own fault**, not abuse. Report it as
  a config problem.

## Finding the abuse contact

For each forger IP:

1. Use the WHOIS/RDAP lookup that `Investigator.pm` already has. That code is
   `:Protected` today. Move it into `Email::Abuse::Investigator::Whois` so both
   classes call one place. Keep the same `:Protected` seam names so the
   existing tests and stubs keep working.
2. Map the owner name to a `%PROVIDER_ABUSE` key where possible
   (`DigitalOcean` -> `digitalocean.com`). WHOIS can name the network rather
   than the company (`MOBINET-MN`, `HUAWEI-CLOUD-SG`, `DIGITALOCEAN-AP`), so a
   trailing two-letter region code is dropped, and the table is asked
   about three things: the reverse-DNS name, the owner name, then the domain
   of the abuse address WHOIS gave (`abuse@mobinet.mn`). Some networks do not
   resemble the owner's domain at all (`CLOUDWEBMANAGE-EU-FR` for Cloud Web
   Manage, `SD-VIN` for OVH US); an entry lists those in its `netnames` array,
   which `provider_abuse_for_network()` matches. An entry's `name` key then
   labels the group, and the raw WHOIS name stays on each address.
3. If the table entry has a `form`, the group is form-first. DigitalOcean is
   form-first: email reports there, X-ARF included, usually get only the
   automatic "use the web form" reply.

An abuse address at a registry (`no-email@apnic.net`,
`search-apnic-not-arin@apnic.net`, `abuse@ripe.net`), or the placeholder
`no-email@` at any domain, is a referral and not a desk: it sends a person back
to the registry's own search and never reaches the owner. Such an address is
no contact, so the table's address and form are used instead, and a group with
nothing else waits for a person.

## Grouping

One group per abuse contact, not one per IP. Six DigitalOcean addresses become
one email with six attachments, because one abuse desk reads them.

    {
        contact  => 'abuse@digitalocean.com',
        form     => 'https://www.digitalocean.com/company/contact/abuse',
        form_first => 1,
        ips      => [ { ip => '64.227.112.18', count => 6 }, ... ],
        total    => 23,
    }

## CLI

    bin/dmarc_abuse --ours 67.205.23.146,34.201.186.177 \
                    --dir ~/dmarc-archive \
                    --out ~/dmarc-abuse/2026-12-12 \
                    --xarf v3

Flags mirror `dmarc-report.pl` where they overlap:

| Flag | Meaning |
|---|---|
| `--ours` | my sending addresses (`DMARC_EXPECTED` also works) |
| `--dir` | directory of report files |
| `--contact` | the address the reports come from (`DMARC_CONTACT` also works) |
| `--file-list FILE` | write the list of files read, one per line |
| `--out DIR` | where to write the abuse text and X-ARF files |
| `--xarf v3\|v4\|none` | X-ARF version, default `v3` |
| `--dry-run` | print, write nothing |

`--contact` and `--out` are needed when X-ARF files are written. It reads
`*.xml`, `*.xml.gz` and `*.zip`, and unpacks a compressed report before it
reads it.

Exit status: 0 clean, 1 forgery found, 2 usage error. Same as
`dmarc-report.pl`, so the cron wrapper can treat both the same way.

`--file-list` is an **output** list. It must never overwrite a report. Copy the
guard from `dmarc-report.pl`: refuse a path that ends in `.xml`, `.xml.gz` or
`.zip`, is a directory, or already holds bytes.

## Sending the reports

`bin/submit_dmarc_report` (built) sends what `dmarc_abuse` writes, so a week of
forgeries does not wait for a person with a mail client:

    submit_dmarc_report -i --bcc --from abuse@example.org \
                        --smtp mail.example.org:2525 --xarf=v4 \
                        ~/Downloads/*.xml

Its flags are the same where they overlap: `--ours`, `--from`, `--smtp`,
`--xarf v3|v4`, `--dry-run`, plus `-i`, `--bcc` and `--bcc-to` from
`submit_abuse_report`. One message goes to each abuse desk, with one X-ARF
file attached for each address, which is the grouping already described above.
Exit status 0 means every message was sent, 1 means one failed, 2 is a usage
error.

A group that is **form-first** is not e-mailed by default. DigitalOcean is one:
its mailbox answers e-mail, X-ARF included, with the standard "use the web
form" reply, so a person must put the report in the form. The run prints the
form URL and the address it left alone, and the exit status stays 0, because a
skipped desk is not a failed send. `--email-form-desks` sends to those desks
anyway and repeats the warning with the form URL beside it, for the case where
a reply from the desk is still worth having.

## Output files

    OUT/
      report.txt                      the summary the run printed
      v3/bandsman.co.uk-2026-12-12-64.227.112.18.xarf.json
      v3/...

The X-ARF writer is its own small class (`...::DMARC::XARF`) with one method
per version, because the two schemas differ:

- v3: `Version`, `ReporterInfo`, `Report{ReportClass, ReportType, SourceIp,
  SourcePort, SmtpMailFromAddress, Samples[]}`. DigitalOcean's reply links v3.
- v4: `xarf_version`, `report_id`, `reporter`, `sender`, `source_identifier`,
  `category: messaging`, `type: spam`, `protocol: smtp`, `smtp_from`,
  `evidence[]`. This is the current standard at <https://xarf.org>.

Both versions embed the original DMARC report as base64 evidence, with a
SHA-256 hash and the byte size, so the receiver can prove it is unchanged.

`t/xarf-schema.t` checks the output against the published schemas: `v3/spam.schema.json`
(draft-07) and `v4/types/messaging-spam.json` (draft 2020-12).

## Linking to Mail-Send-DKIM

The two distributions stay separate. There is no compile-time dependency in
either direction. They meet at the report files:

- `dmarc-weekly.sh` already reads `$HOME/Downloads` and archives to
  `$HOME/dmarc-archive`.
- After archiving, and before it mails its alert, the wrapper runs
  `dmarc_abuse` over the archive. It keeps a state file
  (`~/.dmarc-abuse-seen`) of the archived reports already turned into abuse
  reports. `dmarc_abuse` reads a directory, not a list, so the wrapper links
  the unreported ones into a temporary directory and gives that as `--dir`.
- The wrapper passes `--file-list`, so the reports actually read are known:
  only those are added to the state file, and a run that stopped early is
  tried again next week rather than forgotten. The names stored are the
  archive's own, which carry the reporter, the domain and the period, so a
  report that stays in the archive is not reported twice.
- The step never changes the wrapper's exit status, and a machine without
  `dmarc_abuse` skips it in silence: the distributions stay separate. The
  files it writes are for a person to send, and the wrapper's alert says where
  they are.

If the X-ARF writer later proves useful on its own, move it into a small
`Email::Abuse::XARF` distribution. Do that only when a second caller exists.

## Tests

Add to `t/` with no network calls:

- `t/dmarc.t` — parse fixtures: the clean Google report for `concert-bands.co.uk`
  (one record, DKIM pass), the Yahoo report (no `sp`, no `version` tag), and the
  12 Dec `bandsman.co.uk` report (8 records, all forgeries). Check counts,
  sorting, and that missing tags become empty strings.
- Forgery rules: `ours` match, unknown-but-passing sender, my own failing
  record.
- Grouping: six DigitalOcean IPs collapse into one group.
- `--file-list` refusal cases, copied from `t/dmarc-report.t`.
- CLI: `t/dmarc_abuse.t` runs the programme as a program and replaces the WHOIS
  lookup, so the tests make no network call.  It covers the three exit statuses,
  `--xarf v3` and `v4`, `--xarf none`, `--dry-run`, the file list guard and the
  arguments that are refused.
- Sending: `t/submit_dmarc_script.t` replaces the same lookup and runs a stub
  SMTP server on the loopback address, so it checks the envelope recipients,
  the `--bcc` copy and the attached X-ARF files without a network call.
- X-ARF output: check the JSON shape by hand in `t/xarf.t`. Then check it
  against the published schema in `t/xarf-schema.t`, which skips when no JSON
  schema validator is installed. The schemas are copies in `t/conf/xarf/`, so
  the test makes no network call; the validator it uses is `ajv-cli`.
- CLI tests via `IPC::Open3` with the `File::Temp` stderr pattern already used
  in `t/abuse_check.t`.

Fixtures go in `t/conf/dmarc/`. Strip the base64 evidence from large fixtures
where the exact bytes do not matter.

## Build order

1. Parser and `records()` with tests. No network.
2. Forgery rules and `forgeries()`.
3. WHOIS move to `...::Whois`, then `abuse_groups()`.
4. X-ARF v3 writer, then v4.
5. `bin/dmarc_abuse` (built), then the cron hook in `dmarc-weekly.sh` (built;
   its tests are in `Mail-Send-DKIM`'s `t/dmarc-weekly.t`, with a stand-in for
   `dmarc_abuse`).
6. `bin/submit_dmarc_report` (built), which sends the reports that
   `dmarc_abuse` writes.

Each step passes `prove -lr t/` and `perlcritic --severity 3 lib/` before the
next one starts.
