# Privacy-Preserving Ranked Keyword Search

A Python implementation of a secure search system that enables ranked retrieval from encrypted documents — without exposing the underlying sensitive content.

## Overview

Traditional search systems require documents to be readable to rank them. This project solves that problem using **trapdoor-based keyword hashing** and **TF-IDF scoring**, allowing a user to search an encrypted document store and receive ranked results — all without decrypting the corpus during the search process.

## How It Works

```
Raw Documents
     │
     ▼
TF-IDF Scoring  ──►  Encrypted Inverted Index  (stored on server)
     │
     ▼
Encrypt Documents  (stored on server)

User Query
     │
     ▼
Trapdoor Generation  ──►  Search Encrypted Index  ──►  Ranked Doc IDs
                                                              │
                                                              ▼
                                                   Decrypt Only Retrieved Docs
```

1. **Preprocessing** — Documents are tokenised and scored using TF-IDF
2. **Index Encryption** — Keywords are hashed into trapdoors; postings lists are encrypted with Fernet symmetric encryption
3. **Document Encryption** — Raw documents are encrypted and stored separately
4. **Secure Search** — Query keywords are converted to trapdoors, matched against the encrypted index, and results are ranked by aggregated TF-IDF score
5. **Controlled Decryption** — Only the top-ranked documents are decrypted, and only by an authorised key holder

## Tech Stack

- **Python 3.8+**
- `cryptography` — Fernet symmetric encryption
- `hashlib` — SHA-256 trapdoor generation
- `math`, `collections` — TF-IDF computation

## Setup

```bash
pip install -r requirements.txt
python main.py
```

## Sample Output

```
=== Privacy-Preserving Ranked Keyword Search ===

[✓] Keys generated.
[✓] TF-IDF scores computed.
[✓] Encrypted index built.
[✓] Documents encrypted.
[✓] Index validation passed — 28 terms indexed.
[✓] Document validation passed — 5 documents encrypted.

🔍 Query: ['encrypted', 'cloud', 'privacy']

📊 Ranked Results:
  1. doc2 (score: 0.8320)
     → keyword search over encrypted cloud data preserves user privacy
  2. doc4 (score: 0.5210)
     → data privacy is critical in modern cloud computing environments
  3. doc3 (score: 0.3190)
     → ranked retrieval improves search efficiency in encrypted databases

[✓] Search complete. Documents were never exposed during indexing or retrieval.
```

## Key Concepts

| Concept | Implementation |
|---|---|
| Trapdoor | SHA-256 HMAC of keyword + secret key |
| Encryption | Fernet (AES-128-CBC + HMAC-SHA256) |
| Ranking | TF-IDF aggregated across query terms |
| Validation | Integrity checks at index and document level |

## Project Background

Built as part of an undergraduate Computer Science project at Osmania University, exploring applied cryptography and secure data outsourcing workflows.
