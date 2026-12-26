# Polyscribe for open source agents

Connect an AI agent that you run yourself to iMessage on your iPhone, through [Polyscribe](https://polyscribe.ai). "Open source" describes the agents this is for. It is not the license of this package.

Give your agent this repository and one instruction.

> Connect me to Polyscribe. Follow AGENTS.md, and tell me when to go back to my iPhone.

**For the agent.** Start with [AGENTS.md](AGENTS.md). The reader runs as a command-line program or a local MCP server. Never use another service's reader or ask for account credentials.

**For the owner.** Use a private computer that you trust with your messages. In Polyscribe on the iPhone choose **Open Source**, tap **Copy message** and paste it to your agent. Go back to Polyscribe when the agent says so.

**Works with** agents that can run a program on macOS or Linux and keep files private. An agent that can only add hosted connectors cannot use it. The reader connects only to `api.polyscribe.ai`.

## What's included

| Path | Purpose |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Setup, step by step |
| [PROTOCOL.md](PROTOCOL.md) | Every command, its input and its result |
| [ENCRYPTION.md](ENCRYPTION.md) | The complete message format |
| [RELEASES.md](RELEASES.md) | How to check that this copy is ours and keep only our files |
| [polyscribe.py](polyscribe.py), [reader](reader/) | The program and the reader it builds |
| [verify.py](verify.py), [test_offline.py](test_offline.py) | Checks that need no account, phone or network |

## Updates

The reader installs updates that Polyscribe signed, automatically. [PROTOCOL.md](PROTOCOL.md) says how it checks them.

## Replies

Every reply ends with "Sent via Polyscribe.ai", so people know how it was sent. The Polyscribe app refuses a reply without it. The disclosure can be customized on enterprise plans.

## Privacy

Messages are encrypted between the iPhone and this reader. The relay cannot read them. Your agent can, and whatever model it uses may receive what it reads. Give these tools only to a session of the owner's.

The reader keeps every message it collected, encrypted, until you run `disconnect`. The key is on the same computer, so anyone who can read both can read the messages. Disconnecting on the iPhone stops new messages and does not erase saved ones. Copies in your agent's own history, logs or backups are separate.

## License

Anyone, including a business, may use, change and share this package, but not in a product that competes with Polyscribe. The terms are in [LICENSE](LICENSE), the PolyForm Shield License 1.0.0. Keep it and [NOTICE](NOTICE) with any copy. They cover this package only, not the rest of Polyscribe.

A changed copy is allowed. It no longer carries our signature, so call it your own and not a Polyscribe release.

`requirements.txt` names three packages that pip downloads. They are not in this repository and keep their own licenses.

| Package | License |
| --- | --- |
| cryptography 50.0.2, with OpenSSL inside | Apache 2.0 or BSD 3-Clause. OpenSSL is Apache 2.0 |
| cffi 2.1.1 | MIT-0 |
| pycparser 3.12 | BSD 3-Clause |
