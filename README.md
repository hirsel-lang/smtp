# SMTP for Hirsel

`hirsel.ai/smtp` submits messages to a configured SMTP host over STARTTLS or
implicit TLS. The caller supplies the address, the TLS verification name and one
absolute deadline per operation. The first release tag follows the separate AUTH lane.

## Build and bind

Install Hirsel `v0.4.2-pre`. Run `hirsel pack . --locked -o smtp.hpkg` and use
the reported content root in the dependency row.

```
("smtp", Published(package: "hirsel.ai/smtp", major: 1, root: "<content root>",
    locator: Archive("smtp.hpkg"), authority: [Net, Clock]))
```

The pinned compiler checks the authority ceiling against all package exports.
`reply`, `command` and the message-building functions are pure. The four `live`
functions reach `Net`. `message.date_now` reaches `Clock`. At runtime, callers
grant the capabilities their entry needs. An example connection grant is
`Net=Connect 203.0.113.7/32 587-587;Tls smtp.example.com 587-587 System`.
A private CA uses `Roots(pem)` and a matching `Roots=sha256:<digest>` TLS rule.

## Submit a message

1. Open a session with `smtp.live.open(net, address, target, limits, until)`.
   Use `StartTls` for a server that advertises STARTTLS and `Implicit` for
   one that starts in TLS. Set `target.port` to the supplied address's port.
2. Pass an envelope sender and recipients with a `smtp.message.Message` to
   `smtp.live.send`. The message has its own From, To and Cc header addresses,
   with optional display names. Provide `date_ms` in UTC milliseconds since
   the Unix epoch, and supply a bracketed Message-ID or let the builder generate one.
3. Inspect `Outcome.accepted`, `Outcome.rejected` and `Outcome.queue_text`.
   When every recipient is rejected the client sends RSET and returns the last
   recipient reply. Use `smtp.live.reset` after a synchronized DATA rejection
   and `smtp.live.quit` to close a healthy session. Drop the session after a
   transport or framing failure.

The client verifies every envelope address and builds the message before MAIL.
It applies the smaller of the configured message limit and the post-TLS SIZE
limit. It selects 8bit or quoted-printable for text and base64 for attachments.
An attachment's media type must parse with `std.media_type.parse` and may carry
parameters. A malformed type, or a `multipart` or `message` type, returns
`Unsupported(AttachmentType)`.
It emits canonical CRLF, folds headers and streams SMTP dot-stuffing over DATA.
SMTPUTF8, AUTH, direct MX delivery and plaintext submission are outside this lane.

## Verify

Run `hirsel test . --locked --test-timeout 300` and `hirsel laws check .`.
The [packed example](examples/consumer/main.hirsel) drives STARTTLS and implicit
TLS against aiosmtpd. The same workflow checks MIME with Python's email parser and
checks the authority of every public function on the packed dependency.
