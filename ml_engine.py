import json
import math
import os
import re
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

import numpy as np

import db as db_module

MODEL_VERSION = "2.0.0-ml"


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) of a domain label — high values signal DGA/tunneling."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST of size n (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + 0.5772156649) - (2.0 * (n - 1.0) / n)


class IsolationTree:
    """Single randomized binary isolation tree."""

    def __init__(self, max_depth: int):
        self.max_depth = max_depth
        self.tree: Optional[dict] = None

    def fit(self, X: np.ndarray, rng: np.random.Generator, depth: int = 0) -> dict:
        n_samples, n_features = X.shape
        if depth >= self.max_depth or n_samples <= 1:
            return {"leaf": True, "size": int(n_samples)}

        # Pick a feature with non-zero variance
        mins = X.min(axis=0)
        maxs = X.max(axis=0)
        valid_feats = np.where(maxs > mins)[0]
        if len(valid_feats) == 0:
            return {"leaf": True, "size": int(n_samples)}

        feat = int(rng.choice(valid_feats))
        split = float(rng.uniform(mins[feat], maxs[feat]))
        left_mask = X[:, feat] < split
        if not np.any(left_mask) or np.all(left_mask):
            return {"leaf": True, "size": int(n_samples)}

        return {
            "leaf": False,
            "feat": feat,
            "split": split,
            "left": self.fit(X[left_mask], rng, depth + 1),
            "right": self.fit(X[~left_mask], rng, depth + 1),
        }

    def build(self, X: np.ndarray, rng: np.random.Generator):
        self.tree = self.fit(X, rng, 0)
        return self

    def path_length(self, x: np.ndarray) -> float:
        node = self.tree
        depth = 0
        while node and not node["leaf"]:
            if x[node["feat"]] < node["split"]:
                node = node["left"]
            else:
                node = node["right"]
            depth += 1
        size = node["size"] if node else 1
        return float(depth) + _c_factor(size)


class IsolationForestModel:
    """
    Unsupervised Isolation Forest anomaly detector (pure NumPy, JSON-serializable).
    Returns normalized anomaly scores in [0, 1] where > 0.60 indicates anomalous behavior.
    """

    def __init__(self, n_trees: int = 64, max_samples: int = 128, seed: int = 42):
        self.n_trees = n_trees
        self.max_samples = max_samples
        self.seed = seed
        self.trees: List[IsolationTree] = []
        self.sample_size: int = 0
        self.feature_means: Optional[np.ndarray] = None
        self.feature_stds: Optional[np.ndarray] = None

    def fit(self, X: np.ndarray):
        X = np.asarray(X, dtype=np.float64)
        if X.ndim != 2 or len(X) < 4:
            self.trees = []
            self.sample_size = len(X)
            return self

        self.feature_means = X.mean(axis=0)
        self.feature_stds = np.where(X.std(axis=0) > 1e-9, X.std(axis=0), 1.0)
        Xs = (X - self.feature_means) / self.feature_stds

        n = len(Xs)
        self.sample_size = min(self.max_samples, n)
        max_depth = max(1, int(math.ceil(math.log2(max(self.sample_size, 2)))))
        rng = np.random.default_rng(self.seed)

        self.trees = []
        for _ in range(self.n_trees):
            idx = rng.choice(n, size=self.sample_size, replace=False)
            t = IsolationTree(max_depth).build(Xs[idx], rng)
            self.trees.append(t)
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if not self.trees or self.feature_means is None or self.feature_stds is None:
            return np.zeros(len(X), dtype=np.float64)
        X = np.asarray(X, dtype=np.float64)
        Xs = (X - self.feature_means) / self.feature_stds
        c_n = _c_factor(self.sample_size)
        if c_n <= 0:
            return np.zeros(len(Xs), dtype=np.float64)

        scores = np.zeros(len(Xs), dtype=np.float64)
        for i, row in enumerate(Xs):
            avg_path = sum(t.path_length(row) for t in self.trees) / len(self.trees)
            scores[i] = 2.0 ** (-avg_path / c_n)
        return scores

    def to_dict(self) -> dict:
        return {
            "n_trees": self.n_trees,
            "max_samples": self.max_samples,
            "sample_size": self.sample_size,
            "feature_means": self.feature_means.tolist() if self.feature_means is not None else None,
            "feature_stds": self.feature_stds.tolist() if self.feature_stds is not None else None,
            "trees": [{"max_depth": t.max_depth, "tree": t.tree} for t in self.trees],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "IsolationForestModel":
        m = cls(n_trees=data.get("n_trees", 64), max_samples=data.get("max_samples", 128))
        m.sample_size = data.get("sample_size", 0)
        if data.get("feature_means") is not None:
            m.feature_means = np.array(data["feature_means"], dtype=np.float64)
            m.feature_stds = np.array(data["feature_stds"], dtype=np.float64)
        m.trees = []
        for item in data.get("trees", []):
            t = IsolationTree(item["max_depth"])
            t.tree = item["tree"]
            m.trees.append(t)
        return m


class KMeansClusterer:
    """
    K-Means++ behavioral clustering for network devices (pure NumPy).
    Segments devices into interpretable campus personas.
    """

    def __init__(self, max_k: int = 4, max_iter: int = 40, seed: int = 42):
        self.max_k = max_k
        self.max_iter = max_iter
        self.seed = seed
        self.centroids: Optional[np.ndarray] = None
        self.means: Optional[np.ndarray] = None
        self.stds: Optional[np.ndarray] = None
        self.cluster_labels: Dict[int, str] = {}

    def fit_predict(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float64)
        n = len(X)
        if n == 0:
            return np.array([], dtype=int)
        if n == 1:
            self.means = X.mean(axis=0)
            self.stds = np.ones(X.shape[1], dtype=np.float64)
            self.centroids = np.zeros((1, X.shape[1]), dtype=np.float64)
            self.cluster_labels = {0: self._label_centroid(X[0])}
            return np.array([0], dtype=int)

        k = min(self.max_k, max(2, int(round(math.sqrt(n)))))
        k = min(k, n)

        self.means = X.mean(axis=0)
        self.stds = np.where(X.std(axis=0) > 1e-9, X.std(axis=0), 1.0)
        Xs = (X - self.means) / self.stds

        rng = np.random.default_rng(self.seed)
        # K-Means++ initialization
        centroids = [Xs[int(rng.integers(0, n))]]
        for _ in range(1, k):
            dists = np.min([np.sum((Xs - c) ** 2, axis=1) for c in centroids], axis=0)
            total = dists.sum()
            if total <= 1e-12:
                centroids.append(Xs[int(rng.integers(0, n))])
            else:
                probs = dists / total
                centroids.append(Xs[int(rng.choice(n, p=probs))])
        centroids = np.array(centroids, dtype=np.float64)

        labels = np.zeros(n, dtype=int)
        for _ in range(self.max_iter):
            dists = np.linalg.norm(Xs[:, None, :] - centroids[None, :, :], axis=2)
            new_labels = np.argmin(dists, axis=1)
            if np.array_equal(new_labels, labels):
                break
            labels = new_labels
            for ci in range(k):
                members = Xs[labels == ci]
                if len(members) > 0:
                    centroids[ci] = members.mean(axis=0)

        self.centroids = centroids
        self.cluster_labels = {}
        for ci in range(k):
            raw_members = X[labels == ci]
            if len(raw_members) > 0:
                self.cluster_labels[ci] = self._label_centroid(raw_members.mean(axis=0))
            else:
                self.cluster_labels[ci] = "Balanced Browser"
        return labels

    @staticmethod
    def _label_centroid(raw_mean: np.ndarray) -> str:
        # Feature order: [academic_ratio, entertainment_ratio, gaming_ratio, blocked_ratio, bypass_ratio, log_bytes, log_reqs]
        acad, ent, game, blk, bypass = raw_mean[0], raw_mean[1], raw_mean[2], raw_mean[3], raw_mean[4]
        if blk >= 0.15 or bypass >= 0.10:
            return "Policy Risk / Blocked"
        if game >= 0.25:
            return "Gaming Heavy"
        if ent >= 0.45:
            return "Heavy Media & Social"
        if acad >= 0.45:
            return "Academic Focused"
        return "Balanced Browser"


# Built-in seed training corpus for the Multinomial Naive Bayes Domain Classifier
SEED_DOMAIN_CORPUS: List[Tuple[str, str]] = [
    # Academic & Learning
    ("leetcode.com", "Academic & Learning"), ("github.com", "Academic & Learning"),
    ("stackoverflow.com", "Academic & Learning"), ("geeksforgeeks.org", "Academic & Learning"),
    ("coursera.org", "Academic & Learning"), ("edx.org", "Academic & Learning"),
    ("khanacademy.org", "Academic & Learning"), ("mit.edu", "Academic & Learning"),
    ("stanford.edu", "Academic & Learning"), ("nptel.ac.in", "Academic & Learning"),
    ("moodle.college.edu", "Academic & Learning"), ("canvas.instructure.com", "Academic & Learning"),
    ("docs.python.org", "Academic & Learning"), ("developer.mozilla.org", "Academic & Learning"),
    ("kaggle.com", "Academic & Learning"), ("arxiv.org", "Academic & Learning"),
    ("scholar.google.com", "Academic & Learning"), ("hackerrank.com", "Academic & Learning"),
    ("codeforces.com", "Academic & Learning"), ("codechef.com", "Academic & Learning"),
    ("takeuforward.org", "Academic & Learning"), ("w3schools.com", "Academic & Learning"),
    ("udemy.com", "Academic & Learning"), ("openai.com", "Academic & Learning"),
    ("chatgpt.com", "Academic & Learning"), ("huggingface.co", "Academic & Learning"),
    ("pytorch.org", "Academic & Learning"), ("scikit-learn.org", "Academic & Learning"),
    # Entertainment & Social
    ("youtube.com", "Entertainment & Social"), ("instagram.com", "Entertainment & Social"),
    ("netflix.com", "Entertainment & Social"), ("spotify.com", "Entertainment & Social"),
    ("twitch.tv", "Entertainment & Social"), ("reddit.com", "Entertainment & Social"),
    ("facebook.com", "Entertainment & Social"), ("tiktok.com", "Entertainment & Social"),
    ("snapchat.com", "Entertainment & Social"), ("pinterest.com", "Entertainment & Social"),
    ("hotstar.com", "Entertainment & Social"), ("primevideo.com", "Entertainment & Social"),
    ("soundcloud.com", "Entertainment & Social"), ("vimeo.com", "Entertainment & Social"),
    ("dailymotion.com", "Entertainment & Social"), ("x.com", "Entertainment & Social"),
    ("twitter.com", "Entertainment & Social"), ("linkedin.com", "Entertainment & Social"),
    ("threads.net", "Entertainment & Social"), ("9gag.com", "Entertainment & Social"),
    # Gaming & Arcade
    ("roblox.com", "Gaming & Arcade"), ("steampowered.com", "Gaming & Arcade"),
    ("steamcommunity.com", "Gaming & Arcade"), ("epicgames.com", "Gaming & Arcade"),
    ("chess.com", "Gaming & Arcade"), ("lichess.org", "Gaming & Arcade"),
    ("poki.com", "Gaming & Arcade"), ("crazygames.com", "Gaming & Arcade"),
    ("miniclip.com", "Gaming & Arcade"), ("valorant.com", "Gaming & Arcade"),
    ("riotgames.com", "Gaming & Arcade"), ("minecraft.net", "Gaming & Arcade"),
    ("ea.com", "Gaming & Arcade"), ("blizzard.com", "Gaming & Arcade"),
    ("itch.io", "Gaming & Arcade"), ("coolmathgames.com", "Gaming & Arcade"),
    ("krunker.io", "Gaming & Arcade"), ("slither.io", "Gaming & Arcade"),
    # Proxy & Bypass / Suspicious
    ("nordvpn.com", "Proxy & Bypass"), ("expressvpn.com", "Proxy & Bypass"),
    ("protonvpn.com", "Proxy & Bypass"), ("hide.me", "Proxy & Bypass"),
    ("croxyproxy.com", "Proxy & Bypass"), ("kproxy.com", "Proxy & Bypass"),
    ("proxysite.com", "Proxy & Bypass"), ("torproject.org", "Proxy & Bypass"),
    ("psiphon.ca", "Proxy & Bypass"), ("ultrasurf.us", "Proxy & Bypass"),
    ("tunnelbear.com", "Proxy & Bypass"), ("windscribe.com", "Proxy & Bypass"),
    ("surfshark.com", "Proxy & Bypass"), ("anonymouse.org", "Proxy & Bypass"),
    ("webproxy.to", "Proxy & Bypass"), ("blockaway.net", "Proxy & Bypass"),
    ("unblocksite.org", "Proxy & Bypass"), ("freevpn.me", "Proxy & Bypass"),
    ("v2ray.com", "Proxy & Bypass"), ("shadowsocks.org", "Proxy & Bypass"),
    # Messaging & Collab
    ("whatsapp.com", "Messaging & Collab"), ("telegram.org", "Messaging & Collab"),
    ("discord.com", "Messaging & Collab"), ("slack.com", "Messaging & Collab"),
    ("teams.microsoft.com", "Messaging & Collab"), ("zoom.us", "Messaging & Collab"),
    ("meet.google.com", "Messaging & Collab"), ("signal.org", "Messaging & Collab"),
    # Search & Knowledge
    ("google.com", "Search & Knowledge"), ("bing.com", "Search & Knowledge"),
    ("duckduckgo.com", "Search & Knowledge"), ("wikipedia.org", "Search & Knowledge"),
    ("britannica.com", "Search & Knowledge"), ("quora.com", "Search & Knowledge"),
    ("wolframalpha.com", "Search & Knowledge"), ("yahoo.com", "Search & Knowledge"),
    # Shopping & Services
    ("amazon.in", "Shopping & Services"), ("amazon.com", "Shopping & Services"),
    ("flipkart.com", "Shopping & Services"), ("myntra.com", "Shopping & Services"),
    ("ebay.com", "Shopping & Services"), ("swiggy.com", "Shopping & Services"),
    ("zomato.com", "Shopping & Services"), ("paytm.com", "Shopping & Services"),
    # Cloud & Infrastructure
    ("aws.amazon.com", "Cloud & Infrastructure"), ("cloud.google.com", "Cloud & Infrastructure"),
    ("azure.microsoft.com", "Cloud & Infrastructure"), ("cloudflare.com", "Cloud & Infrastructure"),
    ("vercel.app", "Cloud & Infrastructure"), ("netlify.app", "Cloud & Infrastructure"),
    ("digitalocean.com", "Cloud & Infrastructure"), ("heroku.com", "Cloud & Infrastructure"),
    # Additional representative campus & web patterns for stronger generalization
    ("learn.microsoft.com", "Academic & Learning"), ("classroom.google.com", "Academic & Learning"),
    ("docs.scipy.org", "Academic & Learning"), ("numpy.org", "Academic & Learning"),
    ("tutorialspoint.com", "Academic & Learning"), ("javatpoint.com", "Academic & Learning"),
    ("codecademy.com", "Academic & Learning"), ("brilliant.org", "Academic & Learning"),
    ("researchgate.net", "Academic & Learning"), ("ieee.org", "Academic & Learning"),
    ("acm.org", "Academic & Learning"), ("springer.com", "Academic & Learning"),
    ("pune.edu.in", "Academic & Learning"), ("iitb.ac.in", "Academic & Learning"),
    ("streamtape.com", "Entertainment & Social"), ("crunchyroll.com", "Entertainment & Social"),
    ("disneyplus.com", "Entertainment & Social"), ("hulu.com", "Entertainment & Social"),
    ("music.youtube.com", "Entertainment & Social"), ("shorts.youtube.com", "Entertainment & Social"),
    ("reels.instagram.com", "Entertainment & Social"), ("tv.apple.com", "Entertainment & Social"),
    ("play.roblox.com", "Gaming & Arcade"), ("store.steampowered.com", "Gaming & Arcade"),
    ("play.google.com", "Gaming & Arcade"), ("xbox.com", "Gaming & Arcade"),
    ("playstation.com", "Gaming & Arcade"), ("nintendo.com", "Gaming & Arcade"),
    ("friv.com", "Gaming & Arcade"), ("y8.com", "Gaming & Arcade"),
    ("gameforge.com", "Gaming & Arcade"), ("addictinggames.com", "Gaming & Arcade"),
    ("proxyium.com", "Proxy & Bypass"), ("hidester.com", "Proxy & Bypass"),
    ("vpnbook.com", "Proxy & Bypass"), ("hideproxy.me", "Proxy & Bypass"),
    ("unblockyoutube.co", "Proxy & Bypass"), ("plainproxies.com", "Proxy & Bypass"),
    ("smartproxy.com", "Proxy & Bypass"), ("free-proxy-list.net", "Proxy & Bypass"),
    ("chat.whatsapp.com", "Messaging & Collab"), ("web.telegram.org", "Messaging & Collab"),
    ("app.slack.com", "Messaging & Collab"), ("chat.google.com", "Messaging & Collab"),
    ("search.yahoo.com", "Search & Knowledge"), ("en.wikipedia.org", "Search & Knowledge"),
    ("ask.com", "Search & Knowledge"), ("ecosia.org", "Search & Knowledge"),
    ("shop.flipkart.com", "Shopping & Services"), ("store.amazon.in", "Shopping & Services"),
    ("ajio.com", "Shopping & Services"), ("meesho.com", "Shopping & Services"),
    ("console.aws.amazon.com", "Cloud & Infrastructure"), ("portal.azure.com", "Cloud & Infrastructure"),
    ("dash.cloudflare.com", "Cloud & Infrastructure"), ("cloud.digitalocean.com", "Cloud & Infrastructure"),
]

HIGH_RISK_CATEGORIES = {"Proxy & Bypass", "Gaming & Arcade"}
SUSPICIOUS_TLDS = {"xyz", "top", "gq", "tk", "ml", "cf", "pw", "click", "zip", "mov", "ru", "su"}


class DomainNBClassifier:
    """
    Multinomial Naive Bayes classifier using character n-grams (3-gram & 4-gram)
    and structural domain tokens (TLD, digit/hyphen bins, entropy bins).
    Trained on SEED_DOMAIN_CORPUS + live gateway logs & blocklist.
    """

    def __init__(self, alpha: float = 0.25):
        self.alpha = alpha
        self.classes: List[str] = []
        self.class_log_priors: Dict[str, float] = {}
        self.feature_log_probs: Dict[str, Dict[str, float]] = {}
        self.default_log_prob: Dict[str, float] = {}
        self.vocab_size: int = 0
        self.cv_accuracy: float = 0.0
        self.trained_samples: int = 0

    DOMAIN_KEYWORDS = (
        "edu", "learn", "code", "study", "docs", "acad", "univ", "college", "school", "course",
        "tutorial", "math", "science", "research", "lab", "class", "git", "dev", "stack", "py", "ai",
        "vpn", "proxy", "tor", "tunnel", "unblock", "hide", "anon", "bypass", "socks", "shadow",
        "game", "play", "arcade", "chess", "craft", "steam", "xbox", "riot", "roblox", "poki",
        "tube", "stream", "video", "music", "tv", "reel", "short", "social", "gram", "book", "flix", "plus",
        "chat", "meet", "zoom", "slack", "team", "msg", "mail", "call",
        "search", "wiki", "ask", "know", "dict", "pedia",
        "shop", "store", "mart", "kart", "buy", "pay", "deal", "food",
        "cloud", "aws", "azure", "host", "cdn", "net", "app", "dash", "console", "portal",
    )

    @classmethod
    def extract_tokens(cls, domain: str) -> List[str]:
        d = (domain or "").strip().lower().rstrip(".")
        if not d:
            return []
        parts = d.split(".")
        tld = parts[-1] if len(parts) >= 2 else ""
        sld = parts[-2] if len(parts) >= 2 else parts[0]

        tokens = []
        padded = f"^{sld}$"
        for n in (2, 3, 4):
            for i in range(max(0, len(padded) - n + 1)):
                tokens.append(f"ng{n}:{padded[i:i + n]}")
        for part in parts[:-1]:
            if len(part) >= 2:
                tokens.append(f"lbl:{part}")
                for sub in re.split(r"[-_]", part):
                    if len(sub) >= 2:
                        tokens.append(f"sub:{sub}")
        for kw in cls.DOMAIN_KEYWORDS:
            if kw in d:
                tokens.append(f"kw:{kw}")
                tokens.append(f"kw2:{kw}")
        if tld:
            tokens.append(f"tld:{tld}")
        if d.endswith(".ac.in") or d.endswith(".edu.in") or tld == "edu":
            tokens.append("tld:academic")
            tokens.append("tld:academic2")
        if len(parts) >= 4:
            tokens.append("struct:deep_sub")
        if sum(ch.isdigit() for ch in sld) >= 3:
            tokens.append("struct:many_digits")
        if "-" in sld:
            tokens.append("struct:hyphen")
        ent = shannon_entropy(sld)
        if ent >= 3.6 and len(sld) >= 10:
            tokens.append("struct:high_entropy")
        return tokens

    def _fit_on_pairs(self, pairs: List[Tuple[str, str]]):
        class_counts = Counter()
        token_counts: Dict[str, Counter] = {}
        vocab = set()

        for domain, label in pairs:
            toks = self.extract_tokens(domain)
            if not toks:
                continue
            class_counts[label] += 1
            if label not in token_counts:
                token_counts[label] = Counter()
            token_counts[label].update(toks)
            vocab.update(toks)

        total_docs = sum(class_counts.values())
        self.classes = sorted(class_counts.keys())
        self.vocab_size = max(len(vocab), 1)
        self.trained_samples = total_docs
        self.class_log_priors = {}
        self.feature_log_probs = {}
        self.default_log_prob = {}

        for cls in self.classes:
            self.class_log_priors[cls] = math.log(class_counts[cls] / total_docs)
            total_toks = sum(token_counts[cls].values())
            denom = total_toks + self.alpha * self.vocab_size
            self.default_log_prob[cls] = math.log(self.alpha / denom)
            self.feature_log_probs[cls] = {
                tok: math.log((cnt + self.alpha) / denom)
                for tok, cnt in token_counts[cls].items()
            }

    def fit(self, extra_pairs: Optional[List[Tuple[str, str]]] = None):
        pairs = list(SEED_DOMAIN_CORPUS)
        if extra_pairs:
            # Cap live log samples per domain to avoid class imbalance from noisy telemetry
            seen = Counter()
            for dom, cat in extra_pairs:
                if cat in ("Background & OS Telemetry", "General Web", ""):
                    continue
                key = (dom.lower(), cat)
                if seen[key] < 3:
                    pairs.append(key)
                    seen[key] += 1

        # 5-fold cross-validation accuracy estimate
        if len(pairs) >= 15:
            rng = np.random.default_rng(42)
            idx = rng.permutation(len(pairs))
            folds = np.array_split(idx, 5)
            correct, total = 0, 0
            for fold_i in range(5):
                val_idx = set(folds[fold_i].tolist())
                train_p = [pairs[i] for i in range(len(pairs)) if i not in val_idx]
                val_p = [pairs[i] for i in val_idx]
                tmp = DomainNBClassifier(alpha=self.alpha)
                tmp._fit_on_pairs(train_p)
                for d, y_true in val_p:
                    pred = tmp.predict(d)["predicted_category"]
                    if pred == y_true:
                        correct += 1
                    total += 1
            self.cv_accuracy = round(correct / max(total, 1), 4)

        self._fit_on_pairs(pairs)
        return self

    def predict(self, domain: str) -> dict:
        d = (domain or "").strip().lower().rstrip(".")
        if not self.classes:
            self.fit()

        toks = self.extract_tokens(d)
        parts = d.split(".")
        sld = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
        tld = parts[-1] if len(parts) >= 2 else ""
        entropy = round(shannon_entropy(sld), 3)
        digit_ratio = round(sum(c.isdigit() for c in sld) / max(len(sld), 1), 3)

        log_scores = {}
        for cls in self.classes:
            s = self.class_log_priors[cls]
            fmap = self.feature_log_probs[cls]
            dflt = self.default_log_prob[cls]
            for tok in toks:
                s += fmap.get(tok, dflt)
            log_scores[cls] = s

        # Softmax for calibrated probabilities
        max_s = max(log_scores.values())
        exp_s = {c: math.exp(v - max_s) for c, v in log_scores.items()}
        sum_exp = sum(exp_s.values()) or 1.0
        probs = {c: round(v / sum_exp, 4) for c, v in exp_s.items()}

        best_cat = max(probs.items(), key=lambda x: x[1])[0]
        confidence = probs[best_cat]

        # Structural DGA / bypass risk signals
        signals = []
        structural_risk = 0.0
        if entropy >= 3.75 and len(sld) >= 12:
            structural_risk += 0.45
            signals.append(f"High domain entropy ({entropy} bits/char — possible DGA/tunneling)")
        if digit_ratio >= 0.35 and len(sld) >= 8:
            structural_risk += 0.25
            signals.append(f"High digit ratio ({int(digit_ratio * 100)}%) in domain name")
        if tld in SUSPICIOUS_TLDS:
            structural_risk += 0.20
            signals.append(f"Uncommon/high-risk TLD (.{tld})")
        if len(d) >= 45:
            structural_risk += 0.15
            signals.append(f"Unusually long hostname ({len(d)} chars)")

        bypass_prob = probs.get("Proxy & Bypass", 0.0)
        gaming_prob = probs.get("Gaming & Arcade", 0.0)
        risk_prob = min(1.0, round(max(bypass_prob, gaming_prob * 0.65, structural_risk) + structural_risk * 0.35, 4))

        if bypass_prob >= 0.55:
            signals.append(f"ML n-gram match for Proxy & Bypass ({int(bypass_prob * 100)}%)")
        elif gaming_prob >= 0.60:
            signals.append(f"ML n-gram match for Gaming & Arcade ({int(gaming_prob * 100)}%)")

        is_suspicious = risk_prob >= 0.62 or (entropy >= 3.9 and len(sld) >= 14)

        return {
            "domain": d,
            "predicted_category": best_cat,
            "confidence": confidence,
            "risk_probability": risk_prob,
            "is_suspicious": bool(is_suspicious),
            "entropy": entropy,
            "signals": signals,
            "class_probabilities": dict(sorted(probs.items(), key=lambda x: -x[1])[:4]),
        }

    def to_dict(self) -> dict:
        return {
            "alpha": self.alpha,
            "classes": self.classes,
            "class_log_priors": self.class_log_priors,
            "feature_log_probs": self.feature_log_probs,
            "default_log_prob": self.default_log_prob,
            "vocab_size": self.vocab_size,
            "cv_accuracy": self.cv_accuracy,
            "trained_samples": self.trained_samples,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "DomainNBClassifier":
        m = cls(alpha=data.get("alpha", 1.0))
        m.classes = data.get("classes", [])
        m.class_log_priors = data.get("class_log_priors", {})
        m.feature_log_probs = data.get("feature_log_probs", {})
        m.default_log_prob = data.get("default_log_prob", {})
        m.vocab_size = data.get("vocab_size", 0)
        m.cv_accuracy = data.get("cv_accuracy", 0.0)
        m.trained_samples = data.get("trained_samples", 0)
        return m


class BandwidthForecaster:
    """
    Cyclical Ridge Regression forecaster using 24-hour Fourier harmonics.
    Learns hourly campus traffic patterns and predicts the next 6 hours.
    """

    def __init__(self, l2_lambda: float = 0.5):
        self.l2_lambda = l2_lambda
        self.req_weights: Optional[np.ndarray] = None
        self.byte_weights: Optional[np.ndarray] = None
        self.r2_score: float = 0.0

    @staticmethod
    def _basis(hours: np.ndarray) -> np.ndarray:
        rad = 2.0 * math.pi * hours / 24.0
        return np.column_stack([
            np.ones_like(hours),
            np.sin(rad), np.cos(rad),
            np.sin(2.0 * rad), np.cos(2.0 * rad),
            np.sin(3.0 * rad), np.cos(3.0 * rad),
        ])

    def fit(self, hours: List[int], requests: List[float], bytes_vals: List[float]):
        if len(hours) < 3:
            self.req_weights = None
            self.byte_weights = None
            self.r2_score = 0.0
            return self
        h = np.asarray(hours, dtype=np.float64)
        y_req = np.asarray(requests, dtype=np.float64)
        y_byt = np.asarray(bytes_vals, dtype=np.float64)
        Phi = self._basis(h)
        reg = self.l2_lambda * np.eye(Phi.shape[1])
        reg[0, 0] = 0.0  # Do not regularize bias
        A = Phi.T @ Phi + reg
        self.req_weights = np.linalg.solve(A, Phi.T @ y_req)
        self.byte_weights = np.linalg.solve(A, Phi.T @ y_byt)

        preds = np.maximum(0.0, Phi @ self.req_weights)
        ss_res = float(np.sum((y_req - preds) ** 2))
        ss_tot = float(np.sum((y_req - np.mean(y_req)) ** 2))
        self.r2_score = round(max(0.0, 1.0 - ss_res / ss_tot), 4) if ss_tot > 1e-9 else 0.0
        return self

    def forecast_next_hours(self, start_hour: int, horizon: int = 6) -> List[dict]:
        if self.req_weights is None or self.byte_weights is None:
            return []
        hrs = np.array([(start_hour + i) % 24 for i in range(1, horizon + 1)], dtype=np.float64)
        Phi = self._basis(hrs)
        pred_reqs = np.maximum(0.0, Phi @ self.req_weights)
        pred_bytes = np.maximum(0.0, Phi @ self.byte_weights)
        return [
            {
                "hour": f"{int(h):02d}:00",
                "predicted_requests": int(round(r)),
                "predicted_mb": round(float(b) / (1024 * 1024), 2),
            }
            for h, r, b in zip(hrs, pred_reqs, pred_bytes)
        ]


class NetPlusMLEngine:
    """
    Unified Local Machine Learning Engine for NetPlus Router Gateway:
      1. Isolation Forest — multi-feature traffic anomaly detection
      2. K-Means++ — device behavioral clustering & risk scoring
      3. Multinomial Naive Bayes — character n-gram + entropy domain classifier
      4. Cyclical Ridge Forecaster — next-6-hour traffic & bandwidth forecasting
    """

    def __init__(self):
        self._lock = threading.Lock()
        self.iforest = IsolationForestModel(n_trees=64, max_samples=128, seed=42)
        self.domain_clf = DomainNBClassifier(alpha=0.25)
        self.forecaster = BandwidthForecaster(l2_lambda=0.5)
        self.trained_at: Optional[str] = None
        self.training_windows: int = 0
        self.model_persisted: bool = False
        self._initialized = False

    def _model_path(self, db_path: Optional[str] = None) -> str:
        base = os.path.dirname(db_path or db_module.DB_PATH)
        return os.path.join(base, "ml_model_state.json")

    def ensure_initialized(self, db_path: Optional[str] = None):
        if self._initialized:
            return
        with self._lock:
            if self._initialized:
                return
            path = self._model_path(db_path)
            loaded = False
            if os.path.exists(path):
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        state = json.load(f)
                    if state.get("version") == MODEL_VERSION:
                        self.iforest = IsolationForestModel.from_dict(state["iforest"])
                        self.domain_clf = DomainNBClassifier.from_dict(state["domain_clf"])
                        self.trained_at = state.get("trained_at")
                        self.training_windows = state.get("training_windows", 0)
                        self.model_persisted = True
                        loaded = True
                except Exception:
                    loaded = False
            if not loaded:
                self.domain_clf.fit()
            self._initialized = True

    def _save_state(self, db_path: Optional[str] = None):
        path = self._model_path(db_path)
        payload = {
            "version": MODEL_VERSION,
            "trained_at": self.trained_at,
            "training_windows": self.training_windows,
            "iforest": self.iforest.to_dict(),
            "domain_clf": self.domain_clf.to_dict(),
        }
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f)
            self.model_persisted = True
        except Exception:
            self.model_persisted = False

    def _extract_hourly_windows(self, conn: sqlite3.Connection, since: str, bg_filter: str):
        rows = conn.execute(
            f"""
            SELECT client_ip,
                   MAX(device_name) AS device_name,
                   strftime('%Y-%m-%d', timestamp) AS day,
                   CAST(strftime('%H', timestamp) AS INTEGER) AS hour,
                   CAST(strftime('%w', timestamp) AS INTEGER) AS dow,
                   COUNT(*) AS requests,
                   COALESCE(SUM(bytes_transferred), 0) AS bytes,
                   COUNT(DISTINCT clean_site) AS unique_domains,
                   SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END) AS blocked_cnt,
                   SUM(CASE WHEN category = 'Gaming & Arcade' THEN 1 ELSE 0 END) AS gaming_cnt,
                   SUM(CASE WHEN category = 'Proxy & Bypass' THEN 1 ELSE 0 END) AS bypass_cnt,
                   GROUP_CONCAT(DISTINCT clean_site) AS sites_csv
            FROM access_logs
            WHERE timestamp >= ? {bg_filter}
            GROUP BY client_ip, day, hour
            ORDER BY day DESC, hour DESC
            """,
            (since,),
        ).fetchall()

        windows = []
        vectors = []
        for r in rows:
            ip, dname, day, hour, dow, reqs, byt, uniq, blk, game, bypass, sites_csv = r
            denom = max(reqs, 1)
            sites = [s for s in (sites_csv or "").split(",") if s][:20]
            mean_ent = (
                sum(shannon_entropy(s.split(".")[-2] if "." in s else s) for s in sites) / len(sites)
                if sites else 0.0
            )
            off_hours = 1.0 if (dow in (0, 6) or hour < 8 or hour > 19) else 0.0
            vec = [
                float(reqs),
                math.log1p(max(byt, 0)),
                float(uniq),
                blk / denom,
                game / denom,
                bypass / denom,
                off_hours,
                mean_ent,
            ]
            vectors.append(vec)
            windows.append({
                "ip": ip,
                "device": dname or ip,
                "day": day,
                "hour": hour,
                "requests": reqs,
                "bytes": byt,
                "unique_domains": uniq,
                "blocked": blk,
                "gaming": game,
                "bypass": bypass,
                "mean_entropy": round(mean_ent, 2),
            })
        return windows, np.array(vectors, dtype=np.float64) if vectors else np.empty((0, 8))

    def train(self, db_path: Optional[str] = None, mode: str = "clean") -> dict:
        self.ensure_initialized(db_path)
        target_db = db_path or db_module.DB_PATH
        since = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        bg_filter = "AND is_background=0" if mode == "clean" else ""

        with sqlite3.connect(target_db, timeout=15.0) as conn:
            windows, X = self._extract_hourly_windows(conn, since, bg_filter)
            domain_rows = conn.execute(
                f"SELECT clean_site, category FROM access_logs WHERE timestamp >= ? {bg_filter} LIMIT 2000",
                (since,),
            ).fetchall()
            blocked_rows = conn.execute("SELECT domain FROM blocklist").fetchall()
            hourly_agg = conn.execute(
                f"""
                SELECT CAST(strftime('%H', timestamp) AS INTEGER) AS hr,
                       AVG(cnt), AVG(b)
                FROM (
                    SELECT strftime('%Y-%m-%d', timestamp) AS d,
                           strftime('%H', timestamp) AS timestamp_hr,
                           timestamp,
                           COUNT(*) AS cnt,
                           COALESCE(SUM(bytes_transferred), 0) AS b
                    FROM access_logs
                    WHERE timestamp >= ? {bg_filter}
                    GROUP BY d, timestamp_hr
                )
                GROUP BY hr ORDER BY hr
                """,
                (since,),
            ).fetchall()

        extra_pairs = [(d, c) for d, c in domain_rows if d and c]
        extra_pairs.extend([(b[0], "Proxy & Bypass") for b in blocked_rows if b[0] and any(k in b[0].lower() for k in ("vpn", "proxy", "tor"))])

        with self._lock:
            self.domain_clf.fit(extra_pairs)
            if len(X) >= 4:
                self.iforest.fit(X)
            else:
                self.iforest.trees = []
                self.iforest.sample_size = len(X)

            if len(hourly_agg) >= 3:
                self.forecaster.fit(
                    [int(r[0]) for r in hourly_agg],
                    [float(r[1]) for r in hourly_agg],
                    [float(r[2]) for r in hourly_agg],
                )
            else:
                self.forecaster.req_weights = None
                self.forecaster.byte_weights = None

            self.trained_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.training_windows = len(windows)
            self._save_state(target_db)

        return self.get_status(target_db)

    def predict_domain(self, domain: str, bytes_transferred: int = 0, hour: Optional[int] = None) -> dict:
        self.ensure_initialized()
        with self._lock:
            result = self.domain_clf.predict(domain)
        if bytes_transferred > 50 * 1024 * 1024:
            result["signals"].append(f"Large transfer volume ({round(bytes_transferred / (1024 * 1024), 1)} MB)")
            result["risk_probability"] = min(1.0, round(result["risk_probability"] + 0.15, 4))
        if hour is not None and (hour < 6 or hour >= 23):
            result["signals"].append(f"Late-night access ({hour:02d}:00)")
        return result

    def get_status(self, db_path: Optional[str] = None) -> dict:
        self.ensure_initialized(db_path)
        return {
            "model_version": MODEL_VERSION,
            "trained_at": self.trained_at,
            "model_persisted": self.model_persisted,
            "algorithms": [
                "Isolation Forest (64 trees, 8 behavioral features)",
                "K-Means++ Device Behavioral Clustering",
                "Multinomial Naive Bayes Domain Classifier (3/4-gram + Shannon Entropy)",
                "Cyclical Ridge Regression Bandwidth Forecaster",
            ],
            "isolation_forest": {
                "ready": bool(self.iforest.trees),
                "trees": len(self.iforest.trees),
                "training_windows": self.training_windows,
                "features": 8,
            },
            "domain_classifier": {
                "ready": bool(self.domain_clf.classes),
                "classes": len(self.domain_clf.classes),
                "vocab_size": self.domain_clf.vocab_size,
                "trained_samples": self.domain_clf.trained_samples,
                "cv_accuracy": self.domain_clf.cv_accuracy,
            },
            "bandwidth_forecaster": {
                "ready": self.forecaster.req_weights is not None,
                "r2_score": self.forecaster.r2_score,
            },
        }

    def analyze(self, db_path: Optional[str] = None, mode: str = "clean") -> dict:
        self.ensure_initialized(db_path)
        target_db = db_path or db_module.DB_PATH
        since = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        bg_filter = "AND is_background=0" if mode == "clean" else ""
        today = datetime.now().strftime("%Y-%m-%d")
        current_hour = datetime.now().hour

        with sqlite3.connect(target_db, timeout=15.0) as conn:
            c = conn.cursor()
            device_count, log_count, total_bytes = c.execute(
                f"SELECT COUNT(DISTINCT client_ip), COUNT(*), COALESCE(SUM(bytes_transferred),0) "
                f"FROM access_logs WHERE timestamp >= ? {bg_filter}",
                (since,),
            ).fetchone()

            windows, X = self._extract_hourly_windows(conn, since, bg_filter)

            # Auto-train if we have enough data and haven't trained yet (or data grew significantly)
            if len(X) >= 4 and (not self.iforest.trees or abs(len(X) - self.training_windows) >= 15):
                self.train(target_db, mode=mode)

            # 1. Isolation Forest + Per-Device Hourly Baseline Anomaly Detection
            if_scores = self.iforest.score_samples(X) if len(X) > 0 and self.iforest.trees else np.zeros(len(X))

            # Build per-device baseline map for explainable expected counts
            ip_hour_history: Dict[Tuple[str, int], List[int]] = {}
            ip_all_history: Dict[str, List[int]] = {}
            for w in windows:
                if not (w["day"] == today and w["hour"] == current_hour):
                    ip_hour_history.setdefault((w["ip"], w["hour"]), []).append(w["requests"])
                    ip_all_history.setdefault(w["ip"], []).append(w["requests"])

            anomalies = []
            seen_anomalies = set()
            for idx, w in enumerate(windows):
                score = float(if_scores[idx]) if len(if_scores) > idx else 0.0
                hist = ip_hour_history.get((w["ip"], w["hour"])) or ip_all_history.get(w["ip"], [])
                expected = round(sum(hist) / len(hist), 1) if hist else 0.0
                z_flag = False
                if len(hist) >= 3:
                    mean = sum(hist) / len(hist)
                    std = (sum((v - mean) ** 2 for v in hist) / len(hist)) ** 0.5
                    thresh = max(mean * 2.0, mean + 2.0 * std, mean + 5.0)
                    z_flag = w["requests"] > thresh

                ml_flag = score >= 0.62 and (w["requests"] >= 5 or w["blocked"] >= 2 or w["bypass"] >= 1)
                if (ml_flag or z_flag) and (w["ip"], w["day"], w["hour"]) not in seen_anomalies:
                    seen_anomalies.add((w["ip"], w["day"], w["hour"]))
                    reasons = []
                    if score >= 0.62:
                        reasons.append(f"Isolation Forest score {score:.2f}")
                    if z_flag:
                        reasons.append(f"Volume spike vs baseline ({expected} avg)")
                    if w["blocked"] >= 2:
                        reasons.append(f"{w['blocked']} blocked requests")
                    if w["bypass"] >= 1:
                        reasons.append(f"{w['bypass']} proxy/bypass attempt(s)")
                    if w["mean_entropy"] >= 3.6:
                        reasons.append(f"High domain entropy ({w['mean_entropy']})")

                    severity = "high" if (score >= 0.72 or w["bypass"] >= 2 or (expected > 0 and w["requests"] > expected * 3.5)) else "medium"
                    anomalies.append({
                        "device": w["device"],
                        "ip": w["ip"],
                        "observed": w["requests"],
                        "expected": expected if expected > 0 else round(float(np.median(X[:, 0])), 1) if len(X) else 0.0,
                        "hour": f"{w['hour']:02d}:00",
                        "day": w["day"],
                        "bytes": w["bytes"],
                        "anomaly_score": round(score, 3),
                        "severity": severity,
                        "reasons": reasons,
                    })

            anomalies.sort(key=lambda item: (item["severity"] == "high", item["anomaly_score"], item["observed"]), reverse=True)
            anomalies = anomalies[:15]

            # 2. K-Means++ Device Behavioral Clustering
            dev_rows = c.execute(
                f"""
                SELECT client_ip,
                       MAX(device_name),
                       COUNT(*) AS total_r,
                       COALESCE(SUM(bytes_transferred), 0) AS total_b,
                       COUNT(DISTINCT clean_site) AS uniq_d,
                       SUM(CASE WHEN category = 'Academic & Learning' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN category = 'Entertainment & Social' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN category = 'Gaming & Arcade' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN category = 'Proxy & Bypass' THEN 1 ELSE 0 END)
                FROM access_logs
                WHERE timestamp >= ? {bg_filter}
                GROUP BY client_ip
                ORDER BY total_r DESC
                LIMIT 50
                """,
                (since,),
            ).fetchall()

            device_clusters = []
            if dev_rows:
                dev_vecs = []
                for r in dev_rows:
                    _, _, tot, byt, uniq, acad, ent, game, blk, byp = r
                    d_ = max(tot, 1)
                    dev_vecs.append([acad / d_, ent / d_, game / d_, blk / d_, byp / d_, math.log1p(max(byt, 0)), math.log1p(tot)])
                km = KMeansClusterer(max_k=4, seed=42)
                c_ids = km.fit_predict(np.array(dev_vecs, dtype=np.float64))

                # Latest Isolation Forest score per IP
                ip_max_score: Dict[str, float] = {}
                for idx, w in enumerate(windows):
                    sc = float(if_scores[idx]) if len(if_scores) > idx else 0.0
                    if sc > ip_max_score.get(w["ip"], 0.0):
                        ip_max_score[w["ip"]] = sc

                for r, cid in zip(dev_rows, c_ids):
                    ip, dname, tot, byt, uniq, acad, ent, game, blk, byp = r
                    d_ = max(tot, 1)
                    if_sc = ip_max_score.get(ip, 0.0)
                    risk_score = int(min(100, round(
                        (blk / d_) * 45 + (byp / d_) * 40 + (game / d_) * 25 + if_sc * 35
                    )))
                    risk_level = "High" if risk_score >= 60 else ("Medium" if risk_score >= 30 else "Low")
                    device_clusters.append({
                        "ip": ip,
                        "device": dname or ip,
                        "persona": km.cluster_labels.get(int(cid), "Balanced Browser"),
                        "cluster_id": int(cid),
                        "risk_score": risk_score,
                        "risk_level": risk_level,
                        "anomaly_score": round(if_sc, 3),
                        "requests": tot,
                        "mb_used": round(byt / (1024 * 1024), 2),
                        "academic_pct": round(acad / d_ * 100, 1),
                        "entertainment_pct": round(ent / d_ * 100, 1),
                        "gaming_pct": round(game / d_ * 100, 1),
                        "blocked_count": blk,
                    })
                device_clusters.sort(key=lambda x: (-x["risk_score"], -x["requests"]))

            # 3. Domain Naive Bayes Suspicious Domain Scan (top recent domains)
            recent_domains = c.execute(
                f"""
                SELECT domain, COUNT(*), MAX(client_ip)
                FROM access_logs
                WHERE timestamp >= ? {bg_filter}
                GROUP BY domain
                ORDER BY MAX(id) DESC
                LIMIT 120
                """,
                (since,),
            ).fetchall()

            suspicious_domains = []
            for dom, cnt, sample_ip in recent_domains:
                pred = self.predict_domain(dom)
                if pred["is_suspicious"] or pred["risk_probability"] >= 0.55:
                    suspicious_domains.append({
                        "domain": dom,
                        "hits": cnt,
                        "sample_ip": sample_ip,
                        "predicted_category": pred["predicted_category"],
                        "risk_probability": pred["risk_probability"],
                        "entropy": pred["entropy"],
                        "signals": pred["signals"],
                    })
            suspicious_domains.sort(key=lambda x: (-x["risk_probability"], -x["hits"]))
            suspicious_domains = suspicious_domains[:10]

            # 4. Next-6-Hour Bandwidth Forecast
            if self.forecaster.req_weights is None and len(windows) >= 3:
                hourly_map: Dict[int, List[Tuple[int, int]]] = {}
                for w in windows:
                    hourly_map.setdefault(w["hour"], []).append((w["requests"], w["bytes"]))
                if len(hourly_map) >= 3:
                    hrs = sorted(hourly_map.keys())
                    self.forecaster.fit(
                        hrs,
                        [sum(x[0] for x in hourly_map[h]) / len(hourly_map[h]) for h in hrs],
                        [sum(x[1] for x in hourly_map[h]) / len(hourly_map[h]) for h in hrs],
                    )
            forecast = self.forecaster.forecast_next_hours(current_hour, horizon=6)

            # 5. Human-readable Insights
            insights = []
            if log_count:
                top_category = c.execute(
                    f"SELECT category, COUNT(*) FROM access_logs WHERE timestamp >= ? {bg_filter} GROUP BY category ORDER BY COUNT(*) DESC LIMIT 1",
                    (since,),
                ).fetchone()
                peak_hour = c.execute(
                    f"SELECT CAST(strftime('%H', timestamp) AS INTEGER), COUNT(*) FROM access_logs WHERE timestamp >= ? {bg_filter} GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 1",
                    (since,),
                ).fetchone()
                if top_category:
                    insights.append(f"Dominant traffic category: {top_category[0]} ({top_category[1]:,} requests over 30 days).")
                if peak_hour:
                    insights.append(f"Peak campus network hour: {peak_hour[0]:02d}:00 ({peak_hour[1]:,} requests).")
                if anomalies:
                    insights.append(
                        f"Isolation Forest flagged {len(anomalies)} anomalous device window(s) "
                        f"(highest score: {anomalies[0]['anomaly_score']:.2f} on {anomalies[0]['device']})."
                    )
                else:
                    insights.append("Isolation Forest & baseline checks show normal device traffic behavior.")
                if suspicious_domains:
                    insights.append(
                        f"Naive Bayes Domain Classifier flagged {len(suspicious_domains)} suspicious/high-risk domain(s) "
                        f"(top: {suspicious_domains[0]['domain']} at {int(suspicious_domains[0]['risk_probability'] * 100)}% risk)."
                    )
                if device_clusters:
                    persona_counts = Counter(d["persona"] for d in device_clusters)
                    top_p, top_c = persona_counts.most_common(1)[0]
                    insights.append(f"K-Means++ segmented {len(device_clusters)} device(s); largest cohort is '{top_p}' ({top_c}).")
            else:
                insights.append("Waiting for device traffic. ML models (Domain Classifier pre-trained on campus corpus) will auto-train Isolation Forest & K-Means++ as logs arrive.")

        return {
            "model": "NetPlus Local ML Suite (Isolation Forest + K-Means++ + Naive Bayes + Ridge Forecaster)",
            "model_version": MODEL_VERSION,
            "training_days": 30,
            "training_requests": log_count or 0,
            "devices_trained": device_count or 0,
            "trained_days_required": 1,
            "anomalies": anomalies,
            "device_clusters": device_clusters,
            "suspicious_domains": suspicious_domains,
            "bandwidth_forecast": forecast,
            "ml_status": self.get_status(target_db),
            "insights": insights,
            "privacy": "All 4 ML models train and run 100% locally on this gateway using NumPy; no browsing telemetry ever leaves your network.",
        }


ml_engine = NetPlusMLEngine()
