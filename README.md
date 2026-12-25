# RSA Secure Messaging (Java)

A small sender/receiver demo that sends one message over a TCP socket with **confidentiality** (RSA encryption) and **authentication and integrity** (digital signature). It uses only the standard Java library.

Built as a university Information Systems Security project.

## How it works

1. `RSAGenKey` creates a 2048-bit RSA key pair for the sender and one for the receiver.
2. `RSAEncrypt` (the sender) signs the message with the sender's private key, encrypts it with the receiver's public key, and sends both over TCP.
3. `RSADecrypt` (the receiver) decrypts the message with its private key, then verifies the signature with the sender's public key.

| Purpose | Algorithm |
| --- | --- |
| Encryption | RSA-2048 with OAEP padding (SHA-256, MGF1 with SHA-256) |
| Signature | `SHA256withRSA` |
| Transport | TCP on `localhost:5000`, length-prefixed fields capped at 4096 bytes |

## Tech

Java 11 or newer, `java.security`, `javax.crypto`, `java.net` sockets. No external dependencies.

## How to run

```bash
javac RSAGenKey.java RSAEncrypt.java RSADecrypt.java
java RSAGenKey      # writes the key pairs to keys/
java RSADecrypt     # terminal 1: start the receiver first
java RSAEncrypt     # terminal 2: send the message
```

The receiver prints the decrypted message followed by:

```text
Sender Authentication: SUCCESS
Message Integrity: VERIFIED
```

To send something else, change `plaintext` in `RSAEncrypt.java`.

## Limitations

This is a learning project, not production cryptography.

- Messages are limited to 190 bytes, the maximum for RSA-2048 with OAEP and SHA-256. Real systems use hybrid encryption, for example RSA with AES.
- Private keys are stored unencrypted on disk, and public keys are not certified by any authority.
- There is no replay protection, and the receiver handles one message before exiting.
- The signature covers the plaintext and is sent unencrypted, so someone who guesses the message could confirm the guess.

The `keys/` folder is excluded from version control. Generate your own keys before running.
