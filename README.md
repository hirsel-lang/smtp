# SMTP for Hirsel

`hirsel.ai/smtp` submits messages to a configured SMTP host over STARTTLS or
implicit TLS, with AUTH PLAIN or LOGIN when asked. The caller supplies the address,
the TLS verification name and one absolute deadline per operation.

## Build and bind

Install Hirsel `v0.4.2-pre`. Run `hirsel pack . --locked -o smtp.hpkg` and use
the reported content root in the dependency row.

```
("smtp", Published(package: "hirsel.ai/smtp", major: 2, root: "<content root>",
    locator: Archive("smtp.hpkg"), authority: [Net, Clock, Secret]))
```

The pinned compiler checks the authority ceiling against all package exports.
`reply`, `command` and the message-building functions are pure. The four `live`
functions reach `Net`, and `live.open` also reaches `Secret`. `message.date_now`
reaches `Clock`. At runtime, callers
grant the capabilities their entry needs. An example connection grant is
`Net=Connect 203.0.113.7/32 587-587;Tls smtp.example.com 587-587 System`.
A private CA uses `Roots(pem)` and a matching `Roots=sha256:<digest>` TLS rule.

## Submit a message

1. Open a session with `smtp.live.open(net, address, target, auth, limits, until)`.
   Use `StartTls` for a server that advertises STARTTLS and `Implicit` for
   one that starts in TLS. Set `target.port` to the supplied address's port.
   Pass `None`, `Plain(user, password)` or `Login(user, password)` as `auth`.
2. Pass an envelope sender and recipients with a `mime.Message` from `hirsel.ai/mime@1` to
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
SMTPUTF8, direct MX delivery, plaintext submission and AUTH mechanisms other than
PLAIN and LOGIN are not supported.

## Authenticate

The password is a `Secret`, so the program never holds its bytes. Grant it to the
entry for the submission host:

```
hirsel build app -o submit --grant 'Secret:password=file:smtp.key tls_send(smtp.example.com)'
```

The secret's destination patterns must cover `target.host`, or `open` returns
`Net(Denied)` and sends no part of the credential. Authentication runs after TLS
is established and after the EHLO that follows it (RFC 4954). The mechanism must
be in that reply, or `open` returns `AuthUnavailable`; a mechanism advertised only
before STARTTLS is never used. The runtime encodes the credential and writes it
as one opaque TLS message. A reply other than `235`, such as `535`, returns
`Rejected(stage: Auth, ..)`. A user name must be 1 to 255 visible ASCII bytes, or
`open` returns `Injection(User, at)` before connecting.

## Verify

Run `hirsel test . --all --locked --test-timeout 300`.
The [packed example](examples/consumer/main.hirsel) drives STARTTLS and implicit
TLS against aiosmtpd, with AUTH PLAIN and LOGIN and a refused password. The same workflow checks MIME with Python's email parser and
checks the authority of every public function on the packed dependency.
