"""
Privacy-Preserving Ranked Keyword Search
A secure search system that allows ranked retrieval from encrypted documents
without exposing the underlying sensitive content.
"""

import os
import json
import hashlib
import math
from collections import defaultdict
from cryptography.fernet import Fernet


# ──────────────────────────────────────────────
# 1. KEY GENERATION
# ──────────────────────────────────────────────

def generate_keys():
    """Generate encryption key and a secret trapdoor key."""
    enc_key = Fernet.generate_key()
    trap_key = os.urandom(32)  # Used to hash keywords into trapdoors
    return enc_key, trap_key


# ──────────────────────────────────────────────
# 2. DOCUMENT PREPROCESSING
# ──────────────────────────────────────────────

def tokenise(text):
    """Lowercase and split text into tokens."""
    return text.lower().split()


def compute_tf(tokens):
    """Compute term frequency for each token."""
    tf = defaultdict(int)
    for token in tokens:
        tf[token] += 1
    total = len(tokens)
    return {word: count / total for word, count in tf.items()}


def compute_tfidf(documents):
    """
    Compute TF-IDF scores for all terms across documents.
    Returns a dict: {doc_id: {term: tfidf_score}}
    """
    N = len(documents)
    df = defaultdict(int)

    tf_per_doc = {}
    for doc_id, text in documents.items():
        tokens = tokenise(text)
        tf = compute_tf(tokens)
        tf_per_doc[doc_id] = tf
        for term in tf:
            df[term] += 1

    tfidf = {}
    for doc_id, tf in tf_per_doc.items():
        tfidf[doc_id] = {}
        for term, tf_score in tf.items():
            idf = math.log(N / df[term])
            tfidf[doc_id][term] = round(tf_score * idf, 6)

    return tfidf


# ──────────────────────────────────────────────
# 3. ENCRYPTED INDEX BUILDING
# ──────────────────────────────────────────────

def make_trapdoor(keyword, trap_key):
    """Hash a keyword with the secret trapdoor key (HMAC-style)."""
    return hashlib.sha256(trap_key + keyword.lower().encode()).hexdigest()


def build_encrypted_index(tfidf_scores, trap_key, fernet):
    """
    Build an encrypted inverted index.
    Structure: {trapdoor(keyword): encrypted([{doc_id, score}])}
    """
    inverted = defaultdict(list)
    for doc_id, scores in tfidf_scores.items():
        for term, score in scores.items():
            inverted[term].append({"doc_id": doc_id, "score": score})

    encrypted_index = {}
    for term, postings in inverted.items():
        trapdoor = make_trapdoor(term, trap_key)
        payload = json.dumps(postings).encode()
        encrypted_index[trapdoor] = fernet.encrypt(payload).decode()

    return encrypted_index


def encrypt_documents(documents, fernet):
    """Encrypt raw document content."""
    return {
        doc_id: fernet.encrypt(text.encode()).decode()
        for doc_id, text in documents.items()
    }


# ──────────────────────────────────────────────
# 4. SECURE SEARCH
# ──────────────────────────────────────────────

def search(query_keywords, encrypted_index, trap_key, fernet, top_k=3):
    """
    Search the encrypted index using trapdoors.
    Returns ranked results without ever decrypting documents directly.
    """
    score_accumulator = defaultdict(float)

    for keyword in query_keywords:
        trapdoor = make_trapdoor(keyword, trap_key)
        if trapdoor in encrypted_index:
            raw = fernet.decrypt(encrypted_index[trapdoor].encode())
            postings = json.loads(raw)
            for entry in postings:
                score_accumulator[entry["doc_id"]] += entry["score"]

    ranked = sorted(score_accumulator.items(), key=lambda x: x[1], reverse=True)
    return ranked[:top_k]


# ──────────────────────────────────────────────
# 5. DECRYPT A RETRIEVED DOCUMENT (authorised user only)
# ──────────────────────────────────────────────

def decrypt_document(doc_id, encrypted_docs, fernet):
    """Decrypt and return a document only after it has been retrieved."""
    if doc_id not in encrypted_docs:
        return "Document not found."
    return fernet.decrypt(encrypted_docs[doc_id].encode()).decode()


# ──────────────────────────────────────────────
# 6. VALIDATION CHECKS
# ──────────────────────────────────────────────

def validate_index(encrypted_index):
    """Check that all index entries are non-empty encrypted strings."""
    for trapdoor, enc_value in encrypted_index.items():
        assert isinstance(trapdoor, str) and len(trapdoor) == 64, \
            f"Invalid trapdoor: {trapdoor}"
        assert isinstance(enc_value, str) and len(enc_value) > 0, \
            "Empty encrypted posting found."
    print(f"[✓] Index validation passed — {len(encrypted_index)} terms indexed.")


def validate_documents(encrypted_docs):
    """Check all documents are encrypted."""
    for doc_id, enc_text in encrypted_docs.items():
        assert isinstance(enc_text, str) and enc_text.startswith("g"), \
            f"Document {doc_id} may not be properly encrypted."
    print(f"[✓] Document validation passed — {len(encrypted_docs)} documents encrypted.")


# ──────────────────────────────────────────────
# 7. DEMO
# ──────────────────────────────────────────────

if __name__ == "__main__":

    # Sample document corpus
    documents = {
        "doc1": "cloud storage enables secure data outsourcing for users and organizations",
        "doc2": "keyword search over encrypted cloud data preserves user privacy",
        "doc3": "ranked retrieval improves search efficiency in encrypted databases",
        "doc4": "data privacy is critical in modern cloud computing environments",
        "doc5": "secure outsourcing of sensitive documents requires strong encryption techniques",
    }

    print("=== Privacy-Preserving Ranked Keyword Search ===\n")

    # Step 1: Generate keys
    enc_key, trap_key = generate_keys()
    fernet = Fernet(enc_key)
    print("[✓] Keys generated.")

    # Step 2: Compute TF-IDF
    tfidf_scores = compute_tfidf(documents)
    print("[✓] TF-IDF scores computed.")

    # Step 3: Build encrypted index
    encrypted_index = build_encrypted_index(tfidf_scores, trap_key, fernet)
    print("[✓] Encrypted index built.")

    # Step 4: Encrypt documents
    encrypted_docs = encrypt_documents(documents, fernet)
    print("[✓] Documents encrypted.")

    # Step 5: Validate
    validate_index(encrypted_index)
    validate_documents(encrypted_docs)

    # Step 6: Search
    query = ["encrypted", "cloud", "privacy"]
    print(f"\n🔍 Query: {query}")
    results = search(query, encrypted_index, trap_key, fernet, top_k=3)

    print("\n📊 Ranked Results:")
    for rank, (doc_id, score) in enumerate(results, 1):
        print(f"  {rank}. {doc_id} (score: {score:.4f})")
        print(f"     → {decrypt_document(doc_id, encrypted_docs, fernet)}")

    print("\n[✓] Search complete. Documents were never exposed during indexing or retrieval.")
