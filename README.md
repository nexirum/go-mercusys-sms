# go-mercusys-sms

[![Go Reference](https://pkg.go.dev/badge/github.com/nexirum/go-mercusys-sms.svg)](https://pkg.go.dev/github.com/nexirum/go-mercusys-sms)

Go client for sending, receiving, counting, marking, and deleting SMS messages through the internal web interface of compatible Mercusys 5G/LTE routers.

> **Compatibility notice:** this package uses an undocumented API used by the router's own web UI. Firmware updates may change the protocol.

## Verified hardware

- **Mercusys MB520-5G V1 (5G AX3000)** — send, list Inbox, unread count, mark as read, and delete have been verified on real hardware.
- **Mercusys MB115-4G V1**, firmware `1.9.0 0.9.1 v0001.0 Build 250928` — login, Inbox listing, sending, marking as read, deleting Inbox messages, and listing and deleting Outbox messages have been verified against real hardware. `UnreadCount` is derived from the verified Inbox listing.

Other Mercusys/TP-Link models may use related protocols, but this project does not claim compatibility until a model has been tested.

## Features

- Pure Go implementation; no Python or browser automation.
- Standard library only.
- Encrypted router login compatible with the verified MB520 firmware.
- JSESSIONID and TokenID session handling.
- AES-128-CBC / PKCS#7 payload encryption.
- Router RSA signature generation.
- Send SMS, including the router-reported status when the firmware exposes it.
- List Inbox messages without changing their read state.
- Count unread messages.
- Mark a message as read explicitly.
- Delete Inbox messages.
- List and delete Outbox messages.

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
        Model:              mercusyssms.ModelMB5205G,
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

`SendSMS`, `ListSMS`, `UnreadCount`, `MarkSMSRead`, `DeleteSMS`, `ListSentSMS`, and `DeleteSentSMS` have identical method signatures and result types for both router models. They authenticate automatically on first use. `Login` is also available when explicit authentication is useful.

## Select the router model

Set `Config.Model` explicitly for new clients. An empty value keeps the original
`MB520-5G` default so existing applications do not change behavior.

```go
client, err := mercusyssms.New(mercusyssms.Config{
    BaseURL:  "http://192.168.1.1",
    Model:    mercusyssms.ModelMB1154G,
    Password: "router-password",
})
```

The MB115 default local username is `admin`; the MB520 default is `user`.
Override `Config.Username` only when the router is configured differently.

The MB115 web UI allows only one management session. By default, the client
returns `ErrSessionActive` rather than ending another user's session. Set
`ForceLogin: true` only when logging out the other session is intentional. It
also skips the MB115 availability probe, because some firmware revisions return
HTTP 500 from that probe while an existing session is being replaced.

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

Delete has been verified on real MB520-5G V1 and MB115-4G V1 hardware.

## Command-line test utility

The repository includes `cmd/sms-test` with `list`, `unread-count`, `send`, `mark-read`, `delete`, `outbox`, and `delete-outbox` actions.

PowerShell:

```powershell
$env:MERCUSYS_PASSWORD="your-router-password"

go run ./cmd/sms-test -action list
go run ./cmd/sms-test -action unread-count
go run ./cmd/sms-test -action send -to "+351900000000" -message "Test from Go"
go run ./cmd/sms-test -action mark-read -stack "1,0,0,0,0,0"
go run ./cmd/sms-test -action delete -stack "1,0,0,0,0,0"
go run ./cmd/sms-test -action outbox
go run ./cmd/sms-test -action delete-outbox -stack "1,0,0,0,0,0"
```

For an MB115-4G, pass the model and its HTTP management URL explicitly:

```powershell
go run ./cmd/sms-test -router "http://192.168.1.1" -model MB115-4G -action list
```

If another MB115 web-management session is active and you intentionally want
to replace it, append `-force-login`. That logs the other session out.

The command-line utility intentionally reads the password from `MERCUSYS_PASSWORD` so credentials are not committed to source control.

## Protocol notes

The implementation is based on observed behavior of the router web UIs:

1. MB520-5G gets its RSA parameters from `POST /cgi/getGDPRParm` as JavaScript, uses username `user`, and sends encrypted operations to `/cgi_gdpr?9`.
2. MB115-4G gets the same parameters from `POST /cgi/getParm` as JSON, uses username `admin`, and sends encrypted operations to `/cgi_gdpr`.
3. Both verified protocols use AES-128-CBC with PKCS#7 padding. The AES session material, MD5 authentication hash, and request sequence are signed using the router-provided 512-bit RSA public key.
4. MB115 login encrypts `admin + "\n" + password` and submits it to `/cgi/login` as `data` and `sign` query parameters.
5. After login, the client retains `JSESSIONID` and retrieves the web UI `TokenID`.
6. The MB520 sends JSON operations (`so`, `go`, `gl`, and `do`). The MB115 encodes the equivalent `SET`, `GET`, `GL`, and `DELETE` action list in the encrypted request body.
7. Inbox and Outbox use matching SMS objects on both models: the MB520 names them `DEV2_LTE_SMS_*`, while the MB115 names them `LTE_SMS_*`.
8. The public Go methods and result types are model-independent. Where the MB115 does not provide an MB520-style post-send status object, `SendSMSResult.SendResult` and `SendTime` are left empty rather than invented.
9. Deleting uses the model's inbox-entry object with the corresponding delete operation.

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
