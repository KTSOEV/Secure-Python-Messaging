# Secure Messenger

End-to-end encrypted messenger with RSA-4096 and AES-256 encryption.

## Installation

```bash
pip3 install -r requirements.txt
```

## Usage

**Start server:**
```bash
python3 server.py
```

**Start clients (different terminals):**
```bash
python3 client.py Ali
python3 client.py Bob
python3 client.py Alice
```

## Commands

- Type a name to start private chat with that person
- `@<name>` - Switch to chat with that person  
- `/general` - Chat with everyone
- `/help` - Show help
- `/exit` - Quit

## Encryption

- RSA-4096 for key exchange
- AES-256 for messages
- SHA-256 for integrity check
