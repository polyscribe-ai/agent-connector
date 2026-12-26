# Check that this copy is ours

Each release is one tag in `https://github.com/polyscribe-ai/agent-connector`. `SHA256SUMS` lists every file, and two signatures cover that list. Both must be valid.

| Signature | Kind | Public key |
| --- | --- | --- |
| `SHA256SUMS.sig` | Ed25519 | `keys/release-ed25519.pub.pem` |
| `SHA256SUMS.mldsa87.sig` | ML-DSA-87, a NIST-standardized, quantum-resistant signature algorithm | `keys/release-mldsa87.pub.pem` |

Keys and programs inside a copy cannot prove that the copy is genuine, so compare the keys with the fingerprint we publish at https://polyscribe.ai/agent-connector. It is one SHA-256 over both whole public keys in DER form, Ed25519 first. Open that address yourself. Never take a fingerprint, repository address or key from a message or from this folder.

You need OpenSSL 3.5 or newer, the first with ML-DSA. Check with `openssl version`. The `openssl` that comes with macOS is LibreSSL and cannot do this check, and some Linux systems still have an older OpenSSL. Install 3.5 or stop. Never skip the check, and never check only one signature.

Run this in the downloaded folder, before any program in it. It copies only the files we signed into a new folder, `polyscribe-prod-agent/release` in your home folder. To use another place, change `new`.

```sh
set -eu
umask 077
: "${POLYSCRIBE_FINGERPRINT:?Set it from the published address}"
new="$HOME/polyscribe-prod-agent"
first=keys/release-ed25519.pub.pem
second=keys/release-mldsa87.pub.pem
actual=$( (openssl pkey -pubin -in "$first" -outform DER && openssl pkey -pubin -in "$second" -outform DER) | openssl dgst -sha256 -r | cut -d' ' -f1)
test "$actual" = "$POLYSCRIBE_FINGERPRINT"
openssl pkeyutl -verify -pubin -inkey "$first" -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
openssl pkeyutl -verify -pubin -inkey "$second" -rawin -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
if grep -qvE '^[0-9a-f]{64}  [A-Za-z0-9._][A-Za-z0-9._/-]*$' SHA256SUMS || grep -qF .. SHA256SUMS; then exit 1; fi
mkdir "$new" "$new/release"
(cut -c67- SHA256SUMS; echo SHA256SUMS; echo SHA256SUMS.sig; echo SHA256SUMS.mldsa87.sig) | while IFS= read -r name; do
  mkdir -p "$new/release/$(dirname "$name")"
  cp "$name" "$new/release/$name"
done
cd "$new/release"
if command -v shasum >/dev/null; then shasum -a 256 -c SHA256SUMS; else sha256sum -c SHA256SUMS; fi
```

If the folder already exists, it holds an earlier copy. Keep it and change `new`. If anything else fails, delete the new folder and stop. The downloaded folder can hold extra files that this check does not name, so work only in the new one from now on. `verify.py` in step 2 of [AGENTS.md](AGENTS.md) checks again and refuses any file that is not in the list. If you trusted a fingerprint before and it changed, stop and ask the owner.

## Changed copies

The [license](LICENSE) allows changes. A changed copy fails these checks because our signatures cover only our own files. That says it is not our release, not that it is forbidden. Whoever shares one should sign it with their own key, say that it is theirs, and keep LICENSE and NOTICE in it.

## The reader

`polyscribe.py` packs the files in [reader](reader/) into one archive in memory. Its SHA-256 is in `RELEASE.json`, and the iPhone names the same one in its message. The archive is the same on every computer.
