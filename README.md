# hash-tool

A small command-line helper for CTF challenges: work out what kind of hash a string probably is, then try to recover it from a wordlist. Pure Python, standard library only.

I built it to understand how hash identification and dictionary recovery actually work, the way tools like `hashid` and `hashcat` do, without the moving parts.

> ⚠️ **Only use this on hashes from your own systems, lab VMs or CTF challenges.** Recovering hashes you have no authorization to is likely illegal. This tool is for learning and for challenges where the hash is yours to solve.

## What it does

### Identify

A bare hash only tells you two things: its length and its character set. From those you can narrow down the algorithm, but not always to a single answer, so `identify` returns a shortlist.

```bash
python -m hashtool identify 5f4dcc3b5aa765d61d8327deb882cf99
# Likely: md5, ntlm
```

| Hex length | Candidates |
|---|---|
| 32 | MD5, NTLM |
| 40 | SHA-1 |
| 56 | SHA-224 |
| 64 | SHA-256, SHA3-256 |
| 96 | SHA-384 |
| 128 | SHA-512, SHA3-512 |

### Recover from a wordlist

Given a hash and a wordlist, it hashes each word and stops at the first match. If you don't say which algorithm, it infers the candidates from the hash length.

```bash
python -m hashtool crack 5d41402abc4b2a76b9719d911017c592 wordlist.txt
# Found (md5): hello

python -m hashtool crack <sha256-hash> rockyou.txt -a sha256
```

## How it works

A cryptographic hash is **one-way**: there is no formula to reverse it. The only general way to find the input is to hash candidate inputs and compare, which is exactly what a wordlist attack does. That is also why it only works when the original value is a common word already in your list, and why slow, salted password hashes (bcrypt, argon2) resist it. This tool deliberately covers only fast unsalted digests, which is what CTF "crack this hash" tasks use.

Hashing is `hashlib.new(algorithm, word.encode())` from the standard library; the whole tool is a loop around that call plus the length table above.

## Run the tests

```bash
pip install pytest
python -m pytest
```

The tests hash known inputs and check that `identify` classifies them and `crack` recovers them.

## Roadmap

- [ ] NTLM (MD4) recovery for Windows CTF hashes
- [ ] Reading hashes from a file, one per line
- [ ] A progress counter for large wordlists
- [ ] Optional salt support (`hash:salt`)

## License

[MIT](LICENSE)
