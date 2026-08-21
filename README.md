# go-mercusys-sms

[![Go Reference](https://pkg.go.dev/badge/github.com/nexirum/go-mercusys-sms.svg)](https://pkg.go.dev/github.com/nexirum/go-mercusys-sms)

Go client for sending, receiving, counting, marking, and deleting SMS messages through the internal web interface of compatible Mercusys 5G/LTE routers.

> **Compatibility notice:** this package uses an undocumented API used by the router's own web UI. Firmware updates may change the protocol.

## Verified hardware

- **Mercusys MB520-5G V1 (5G AX3000)** — send, list Inbox, unread count, mark as read, and delete have been verified on real hardware.

Other Mercusys/TP-Link models may use related protocols, but this project does not claim compatibility until a model has been tested.

## Features

- Pure Go implementation; no Python or browser automation.
- Standard library only.
- Encrypted router login compatible with the verified MB520 firmware.
- JSESSIONID and TokenID session handling.
- AES-128-CBC / PKCS#7 payload encryption.
- Router RSA signature generation.
- Send SMS and query send status.
- List Inbox messages without changing their read state.
- Count unread messages.
- Mark a message as read explicitly.
- Delete Inbox messages.

## Install

```bash
go get github.com/nexirum/go-mercusys-sms
```

## Quick start

```go
package main

import (
    "context"
    "log"

    mercusyssms "github.com/nexirum/go-mercusys-sms"
)

func main() {
    client, err := mercusyssms.New(mercusyssms.Config{
        BaseURL:            "https://192.168.1.254",
        Password:           "router-password",
        InsecureSkipVerify: true,
    })
    if err != nil {
        log.Fatal(err)
    }

    result, err := client.SendSMS(
        context.Background(),
        "+351900000000",
        "Hello from Go",
    )
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("success=%v sendResult=%s", result.Success, result.SendResult)
}
```

`SendSMS`, `ListSMS`, `UnreadCount`, `MarkSMSRead`, and `DeleteSMS` authenticate automatically on first use. `Login` is also available when explicit authentication is useful.

## Read the Inbox

```go
messages, err := client.ListSMS(ctx)
if err != nil {
    log.Fatal(err)
}

for _, sms := range messages {
    fmt.Printf("from=%s time=%s unread=%v\n%s\n",
        sms.From,
        sms.ReceivedTime,
        sms.Unread,
        sms.Content,
    )
}
```

`ListSMS` does **not** mark messages as read.

The router returns a `Stack` value for each Inbox entry. The package exposes it in `SMSMessage` because the firmware requires it for state-changing operations. Treat this value as opaque and pass the `SMSMessage` returned by `ListSMS` back to the package rather than constructing a stack manually.

## Count unread messages

```go
count, err := client.UnreadCount(ctx)
if err != nil {
    log.Fatal(err)
}
fmt.Printf("unread=%d\n", count)
```

`UnreadCount` is derived from `ListSMS`; it does not rely on a separate firmware unread-count endpoint and does not change message state.

## Mark a message as read

```go
messages, err := client.ListSMS(ctx)
if err != nil {
    log.Fatal(err)
}

if len(messages) > 0 && messages[0].Unread {
    if err := client.MarkSMSRead(ctx, messages[0]); err != nil {
        log.Fatal(err)
    }
}
```

## Delete a message

```go
messages, err := client.ListSMS(ctx)
if err != nil {
    log.Fatal(err)
}

if len(messages) > 0 {
    if err := client.DeleteSMS(ctx, messages[0]); err != nil {
        log.Fatal(err)
    }
}
```

Delete has been verified on the Mercusys MB520-5G V1.

## Command-line test utility

The repository includes `cmd/sms-test` with five actions: `list`, `unread-count`, `send`, `mark-read`, and `delete`.

PowerShell:

```powershell
$env:MERCUSYS_PASSWORD="your-router-password"

go run ./cmd/sms-test -action list
go run ./cmd/sms-test -action unread-count
go run ./cmd/sms-test -action send -to "+351900000000" -message "Test from Go"
go run ./cmd/sms-test -action mark-read -stack "1,0,0,0,0,0"
go run ./cmd/sms-test -action delete -stack "1,0,0,0,0,0"
```

The command-line utility intentionally reads the password from `MERCUSYS_PASSWORD` so credentials are not committed to source control.

## Protocol notes

The implementation is based on observed behavior of the MB520-5G V1 web UI:

1. `POST /cgi/getGDPRParm` returns the RSA modulus, exponent, and sequence value.
2. The verified firmware uses the local internal username `user`.
3. Login and subsequent operations use AES-128-CBC with PKCS#7 padding.
4. The AES session material, MD5 authentication hash, and request sequence are signed using the router-provided RSA public key.
5. Encrypted operations are sent to `/cgi_gdpr?9`.
6. After login, the client retains `JSESSIONID` and retrieves the web UI `TokenID`.
7. Sending uses `DEV2_LTE_SMS_SENDNEWMSG` with operation `so`, followed by `go` for status.
8. Inbox loading uses `DEV2_LTE_SMS_RECVMSGBOX`, then `DEV2_LTE_SMS_RECVMSGENTRY` with operation `gl`.
9. Marking as read uses `DEV2_LTE_SMS_RECVMSGENTRY` with operation `so` and `unread=0`.
10. Deleting uses `DEV2_LTE_SMS_RECVMSGENTRY` with operation `do`.

These are implementation details, not a public API contract from Mercusys.

## Router session / HTTP 406 note

During testing, the MB520 occasionally returned `406 Not Acceptable` from `/cgi/getGDPRParm` while the web-management session was in an unusual state. Logging into the router web UI and then logging out restored normal API access. If you encounter a persistent 406, verify that no stale or conflicting web-management session is active before treating it as a library compatibility failure.

## SendResult

`SendSMSResult.SendResult` is deliberately exposed as a string. The verified router returned `"3"` after successful sends, but the complete firmware state mapping has not been documented, so the package does not assign guessed meanings to other values.

## SMS timestamps

`SMSMessage.ReceivedTime` is deliberately exposed as the raw firmware string, for example `2026-08-21 11:46:35`. Firmware timezone semantics have not been fully documented, so the package does not silently convert it to `time.Time`.

## Security

- Do not hard-code router passwords in source code committed to version control.
- `InsecureSkipVerify: true` disables TLS certificate verification. Use it only on a trusted local network when required by the router's self-signed certificate.
- The package does not log passwords, AES keys, session cookies, TokenID values, phone numbers, or decrypted API payloads.
- This package is intended to automate a router you own or are authorized to administer.

## Documentation

Package documentation is generated from Go doc comments and examples and is designed to render cleanly on [pkg.go.dev](https://pkg.go.dev/github.com/nexirum/go-mercusys-sms).

## License

MIT. See [LICENSE](LICENSE).
