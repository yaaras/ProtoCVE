"""
Method 3: TextRank — Graph-Based Keyword Extraction

Reference:
  Mihalcea & Tarau (2004), "TextRank: Bringing Order into Texts."
  Graph-based NLP analysis applied in security research by:
  - Li et al. (USENIX Security 2021), "SYSPART" — uses graph-based analysis
    of system documentation and code for privilege separation.
  - Wüchner et al. (USENIX Security 2014), "Malware analysis with graph-based
    runtime models" — applies graph ranking to identify key behavioral terms.

Approach:
  1. Tokenize each protocol's Wikipedia text into sentences and filter words.
  2. Build an undirected co-occurrence graph: nodes = words, edges = words
     co-occurring within a sliding window of size 4.
  3. Run PageRank on the graph to score each word by structural importance.
  4. Return top-N words by PageRank score.
"""

import networkx as nx
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize

from corpus import fetch_combined_corpus, PROTOCOLS
from filters import filter_keywords

nltk.download("punkt", quiet=True)
nltk.download("punkt_tab", quiet=True)
nltk.download("stopwords", quiet=True)
nltk.download("averaged_perceptron_tagger_eng", quiet=True)

STOP_WORDS = set(stopwords.words("english"))
WINDOW_SIZE = 4

# POS tags to keep: nouns and adjectives only (per original TextRank paper)
ALLOWED_POS = {"NN", "NNS", "NNP", "NNPS", "JJ", "JJR", "JJS"}


def _tokenize(text: str) -> list[list[str]]:
    """Tokenize text into sentences of POS-filtered words (nouns + adjectives)."""
    sentences = sent_tokenize(text)
    result = []
    for sent in sentences:
        words = word_tokenize(sent.lower())
        tagged = nltk.pos_tag(words)
        filtered = [
            w
            for w, pos in tagged
            if w.isalpha() and len(w) > 2 and w not in STOP_WORDS and pos in ALLOWED_POS
        ]
        result.append(filtered)
    return result


def _build_graph(sentences: list[list[str]]) -> nx.Graph:
    """Build word co-occurrence graph with sliding window."""
    graph = nx.Graph()
    for words in sentences:
        for i, w1 in enumerate(words):
            for j in range(i + 1, min(i + WINDOW_SIZE, len(words))):
                w2 = words[j]
                if w1 != w2:
                    if graph.has_edge(w1, w2):
                        graph[w1][w2]["weight"] += 1
                    else:
                        graph.add_edge(w1, w2, weight=1)
    return graph


def extract_keywords(
    protocols: list[str] = PROTOCOLS,
    n: int = 10,
) -> dict[str, list[str]]:
    results = {}
    for proto in protocols:
        content = fetch_combined_corpus(proto)
        if not content:
            results[proto] = []
            continue

        sentences = _tokenize(content)
        graph = _build_graph(sentences)

        if len(graph) == 0:
            results[proto] = []
            continue

        scores = nx.pagerank(graph, weight="weight")
        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        # Over-generate candidates, then filter
        candidates = [word for word, _ in ranked[: n * 5]]
        results[proto] = filter_keywords(candidates, proto, n * 3)

    return results
