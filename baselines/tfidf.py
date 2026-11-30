"""
Method 1: TF-IDF Keyword Extraction from Wikipedia Articles

Reference:
  Salton & Buckley (1988), "Term-weighting approaches in automatic text retrieval."
  Extended in security contexts by:
  - Neuhaus & Zimmermann (CCS 2010), "Security Trend Analysis with CVE Topic
    Models" — uses TF-IDF as a baseline for vulnerability topic extraction.
  - Bao et al. (USENIX Security 2022), "V-SZZ" — applies TF-IDF for linking
    vulnerability-related commits to CVEs.

Approach:
  1. Build a corpus from Wikipedia articles for all target protocols.
  2. Compute TF-IDF with unigrams and bigrams, treating each protocol's article
     as a separate document.
  3. Inter-protocol contrast: terms that are common across all protocols get
     down-weighted; protocol-specific terms are promoted.
  4. For each protocol, rank terms by TF-IDF weight and return top-N.
"""

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from corpus import fetch_all_combined, PROTOCOLS
from filters import filter_keywords


def extract_keywords(
    protocols: list[str] = PROTOCOLS,
    n: int = 10,
) -> dict[str, list[str]]:
    documents = fetch_all_combined(protocols)

    # Filter out protocols with empty content
    proto_order = [p for p in documents if documents[p].strip()]
    corpus = [documents[p] for p in proto_order]

    # Adapt max_df to corpus size to avoid sklearn's
    # "max_df corresponds to < documents than min_df" error
    num_docs = len(corpus)
    max_df = max(2, int(num_docs * 0.85)) if num_docs > 2 else num_docs

    vectorizer = TfidfVectorizer(
        max_features=5000,
        stop_words="english",
        ngram_range=(1, 2),
        min_df=1,
        max_df=max_df,
        token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z0-9]{2,}\b",
    )

    tfidf_matrix = vectorizer.fit_transform(corpus)
    features = vectorizer.get_feature_names_out()

    results = {}
    for i, proto in enumerate(proto_order):
        scores = tfidf_matrix[i].toarray().flatten()
        top_idx = np.argsort(scores)[::-1]
        # Over-generate candidates, then filter down to n
        # Over-generate heavily; cross-protocol dedup in keyword_search.py will trim
        candidates = [features[j] for j in top_idx if scores[j] > 0][: n * 5]
        results[proto] = filter_keywords(candidates, proto, n * 3)

    # Include protocols that had empty content with empty keyword lists
    for p in protocols:
        if p not in results:
            results[p] = []

    return results
