# Message encryption

This is the complete format, called Polyscribe/2, that the iPhone and this reader use. It is published so that anyone can check it. [dot.py](reader/dot.py) and [openagent_pairing.py](reader/openagent_pairing.py) implement it.

It has no cipher of its own. It combines these published algorithms:

| Purpose | Algorithm |
| --- | --- |
| Encryption | [HPKE](https://www.rfc-editor.org/rfc/rfc9180) base mode with X-Wing (ML-KEM-768 and X25519), HKDF-SHA-256 and AES-256-GCM |
| Signatures | ML-DSA-87, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| Pairing proofs | HMAC-SHA-256 |
| Identifiers | SHA-256, in lowercase hexadecimal |

`+` joins bytes and `/` is a literal slash. Text is UTF-8. Binary values travel as Base64 in JSON. Times are Unix seconds.

## Pairing

1. Each side makes an ML-DSA-87 key pair. Its 2,592-byte public key is its identity.
2. The reader sends the relay an X-Wing public key, `binding`, which is the SHA-256 of its Base64 identity, and the SHA-256 of REFERENCE. REFERENCE is the one-use code in the message the owner copied. The iPhone and the reader never send it to the relay.
3. The iPhone seals the invitation `PS2.LINK.SECRET` to that key with HPKE. The `info` is `Polyscribe/Openagent/PS2/1/REFERENCE/BINDING`. LINK and SECRET are 64 hexadecimal characters each.
4. Each side proves its identity with HMAC-SHA-256. The key is the text of SECRET. The reader's input is `Polyscribe/2/agent/LINK/IDENTITY` and the iPhone's is `Polyscribe/2/phone/IDENTITY`, with IDENTITY in Base64.
5. Each side checks the other's proof and keeps that identity. A different one is refused from then on.

## Tickets

A ticket is a public key for one message. The receiver makes it in advance and keeps the private key.

- `key`: an ML-KEM-768 public key (1,184 bytes) + an X25519 public key (32 bytes)
- `until`: when it ends
- `proof`: the receiver's ML-DSA-87 signature of `CONTEXT + until + "/" + key`

CONTEXT is `Polyscribe/2/XWing-AES256GCM-MLDSA87/ticket/SENDER/RECEIVER/`. SENDER and RECEIVER are the SHA-256 of the identities of the message's sender and receiver, here and below. A sender checks `proof` before it uses a ticket.

## Messages

1. `slot` is the SHA-256 of the ticket's `key`.
2. `info` is `Polyscribe/2/XWing-AES256GCM-MLDSA87/packet/SENDER/RECEIVER/` + `slot`.
3. The sender encrypts the message, a JSON object, to the ticket's `key` with HPKE, that `info` and no additional data. The result is `enc` (1,120 bytes) and `ciphertext`, which includes the 16-byte tag.
4. `signature` is the sender's ML-DSA-87 signature of `info + enc + ciphertext`.

The receiver finds the private key by `slot`, checks `signature` and only then decrypts. After that it deletes the private key, so a ticket opens one message.

## Attachments

The encrypted message holds a random 32-byte `key`, the number of `parts` and `files`, and a `fingerprint`. Each part is a 12-byte nonce + AES-256-GCM ciphertext, with the additional data `Polyscribe/media/1/SLOT/INDEX`. A part is a line of JSON (`file`, `name`, `mime`, `size`, `offset`), a newline, and at most 1 MiB of the file. `fingerprint` is the SHA-256 of the SHA-256 digests of each file's name, type and content, in order.

## What the relay sees

It handles the identities, tickets, `slot`, sizes and times and the sealed invitation. It never has a private key, so it cannot read a message or an attachment.
