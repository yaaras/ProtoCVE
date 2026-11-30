"""
Method 4: KeyBERT — Keyword Extraction with BERT Embeddings

Reference:
  Grootendorst (2020), "KeyBERT: Minimal keyword extraction with BERT."
  Neural embedding approaches for security text analysis explored in:
  - Li et al. (USENIX Security 2021), "SySeVR: A Framework for Using Deep
    Learning to Detect Software Vulnerabilities" — leverages neural
    representations for vulnerability-relevant term identification.
  - Le et al. (USENIX Security 2022), "Log Parsing with Prompt-based Few-shot
    Learning" — uses transformer embeddings on system/security logs.

Approach:
  1. Encode the protocol document with a sentence-BERT model
     (all-MiniLM-L6-v2, 384-dim).
  2. Encode all candidate n-grams (uni- and bigrams) from the document.
  3. Compute cosine similarity between the document embedding and each
     candidate.
  4. Apply Maximal Marginal Relevance (MMR) to balance relevance and diversity:
     MMR(c) = λ·sim(c, doc) - (1-λ)·max_{c' ∈ S} sim(c, c')
  5. Return top-N keywords.
"""

from keybert import KeyBERT

from corpus import fetch_combined_corpus, PROTOCOLS, WIKI_QUERIES
from filters import filter_keywords

_model = None


def _get_model() -> KeyBERT:
    global _model
    if _model is None:
        _model = KeyBERT(model="all-MiniLM-L6-v2")
    return _model


def _is_coherent_bigram(bigram: str, text: str) -> bool:
    """Check that a bigram appears as an actual phrase in the source text."""
    return bigram.lower() in text.lower()


def extract_keywords(
    protocols: list[str] = PROTOCOLS,
    n: int = 10,
) -> dict[str, list[str]]:
    kw_model = _get_model()
    results = {}

    for proto in protocols:
        content = fetch_combined_corpus(proto)
        if not content:
            results[proto] = []
            continue

        # Truncate to ~5000 words to stay within model capacity
        truncated = " ".join(content.split()[:5000])

        # Use protocol-related seed keywords to guide toward security terms
        full_name = WIKI_QUERIES.get(proto, proto)
        seed = [
            "vulnerability",
            "exploit",
            "attack",
            "security",
            full_name.lower(),
            proto.lower(),
        ]

        # Over-generate candidates, then filter
        keywords = kw_model.extract_keywords(
            truncated,
            keyphrase_ngram_range=(1, 2),
            stop_words="english",
            use_mmr=True,
            diversity=0.7,
            top_n=n * 8,
            seed_keywords=seed,
        )

        # Filter out incoherent bigrams (word fragments that don't appear
        # as actual adjacent words in the source text)
        candidates = []
        for kw, _score in keywords:
            words = kw.split()
            if len(words) > 1 and not _is_coherent_bigram(kw, content):
                continue
            candidates.append(kw)

        results[proto] = filter_keywords(candidates, proto, n * 3)

    return results
