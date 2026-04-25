"""
Method 2: RAKE — Rapid Automatic Keyword Extraction

Reference:
  Rose et al. (2010), "Automatic Keyword Extraction from Individual Documents."
  Applied in security text mining by:
  - Votipka et al. (USENIX Security 2020), "Understanding security mistakes
    developers make" — uses keyword extraction on developer discussions.
  - Acar et al. (USENIX Security 2017), "Comparing the Usability of
    Cryptographic APIs" — extracts key concepts from security documentation.

Approach:
  1. Feed each protocol's Wikipedia + RFC text into RAKE (cleaner than
     full CVE corpus, which adds too much noise for RAKE's phrase-splitting).
  2. Augment RAKE's stopword list with domain-specific generic terms so
     they act as phrase delimiters, not keyword candidates.
  3. RAKE identifies candidate keywords by splitting text on stopwords and
     phrase delimiters, scoring by word degree / word frequency.
  4. Post-filter with POS tagging: keep only phrases whose words are
     predominantly nouns or adjectives (filters out verb phrases like
     "ultimately enables", "substantially reducing").
  5. Return top-N single or multi-word keywords.
"""

import nltk

nltk.download("stopwords", quiet=True)
nltk.download("punkt_tab", quiet=True)
nltk.download("averaged_perceptron_tagger_eng", quiet=True)

from nltk.corpus import stopwords as nltk_stopwords
from rake_nltk import Rake

from corpus import fetch_wikipedia, fetch_rfc_text, PROTOCOLS
from filters import filter_keywords, GENERIC_SINGLE_WORDS

# POS tags considered "content" words (nouns + adjectives)
_CONTENT_POS = {"NN", "NNS", "NNP", "NNPS", "JJ", "JJR", "JJS"}


def _build_stopwords() -> set[str]:
    """Merge NLTK English stopwords with our domain-specific generic terms.

    Feeding these to RAKE as stopwords means they act as phrase delimiters,
    so phrases like "ultimately enables" are split into "ultimately" and
    "enables" (which are then individually too short/generic to survive).
    """
    base = set(nltk_stopwords.words("english"))
    base |= GENERIC_SINGLE_WORDS
    return base


def _is_noun_phrase(phrase: str) -> bool:
    """Check that at least one word in the phrase is a noun or adjective.

    Filters out verb-heavy phrases like "substantially reducing",
    "syntactically incorrect", "ultimately enables".
    """
    words = phrase.split()
    tagged = nltk.pos_tag(words)
    return any(pos in _CONTENT_POS for _, pos in tagged)


def _word_freq(text: str) -> dict[str, int]:
    """Count word frequencies in text (lowercased, alpha-only)."""
    freq: dict[str, int] = {}
    for word in text.lower().split():
        cleaned = "".join(c for c in word if c.isalpha())
        if len(cleaned) > 2:
            freq[cleaned] = freq.get(cleaned, 0) + 1
    return freq


def extract_keywords(
    protocols: list[str] = PROTOCOLS,
    n: int = 10,
) -> dict[str, list[str]]:
    # Build augmented stopwords once
    custom_stopwords = _build_stopwords()

    rake = Rake(
        stopwords=custom_stopwords,
        min_length=1,
        max_length=2,
        include_repeated_phrases=False,
    )

    results = {}
    for proto in protocols:
        # Use Wikipedia + RFC only — CVE/Exploit-DB corpus is too noisy
        # for RAKE's phrase-splitting approach (product names, random
        # fragments dominate RAKE scores)
        wiki = fetch_wikipedia(proto)
        rfc = fetch_rfc_text(proto)
        content = "\n\n".join(p for p in [wiki, rfc] if p.strip())

        if not content:
            results[proto] = []
            continue

        rake.extract_keywords_from_text(content)
        # Use scored phrases so we can filter by RAKE score
        scored_phrases = rake.get_ranked_phrases_with_scores()

        # Build word frequency map — reject phrases containing rare words
        freq = _word_freq(content)
        min_freq = 5

        # Over-generate, then apply filters
        candidates = []
        seen: set[str] = set()
        for score, phrase in scored_phrases:
            norm = phrase.lower().strip()
            if len(norm) <= 2 or norm in seen:
                continue

            # Skip very low RAKE scores (noise)
            if score < 2.0:
                continue

            words = norm.split()

            # Reject phrases where any word appears fewer than min_freq times
            if any(freq.get(w, 0) < min_freq for w in words):
                continue

            # Reject phrases that are purely short words (≤3 chars)
            if all(len(w) <= 3 for w in words):
                continue

            # POS filter: require at least one noun or adjective
            if not _is_noun_phrase(norm):
                continue

            candidates.append(norm)
            seen.add(norm)
            if len(candidates) >= n * 10:
                break

        results[proto] = filter_keywords(candidates, proto, n * 3)

    return results
