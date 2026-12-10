"""
Train a calibrated TF-IDF + Logistic Regression phishing detection pipeline
using the Kaggle `naserabdullahalam/phishing-email-dataset` corpus.
"""

from pathlib import Path
import joblib
import kagglehub
import pandas as pd
from kagglehub import KaggleDatasetAdapter
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

MODEL_OUTPUT = Path(__file__).resolve().parent / "phishing_model.joblib"


def load_phishing_corpus(file_path: str = "phishing_email.csv") -> pd.DataFrame:
    df = kagglehub.load_dataset(
        KaggleDatasetAdapter.PANDAS,
        "naserabdullahalam/phishing-email-dataset",
        file_path,
    )
    if "text_combined" in df.columns:
        df["combined_text"] = df["text_combined"].fillna("")
    else:
        sender = df["sender"].fillna("") if "sender" in df.columns else ""
        subject = df["subject"].fillna("") if "subject" in df.columns else ""
        body = df["body"].fillna("") if "body" in df.columns else ""
        urls = df["urls"].fillna("").astype(str) if "urls" in df.columns else ""
        df["combined_text"] = (
            "Sender: " + sender + "\nSubject: " + subject + "\nURLs: " + urls + "\n" + body
        )
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    return df


def train() -> None:
    df = load_phishing_corpus()
    X_train, X_test, y_train, y_test = train_test_split(
        df["combined_text"],
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )

    pipeline = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    max_features=50000,
                    sublinear_tf=True,
                    stop_words="english",
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    C=2.0,
                    class_weight="balanced",
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)
    probs = pipeline.predict_proba(X_test)[:, 1]
    preds = (probs >= 0.5).astype(int)

    print(f"ROC-AUC: {roc_auc_score(y_test, probs):.4f}")
    print(classification_report(y_test, preds, target_names=["legitimate", "phishing"]))

    joblib.dump(pipeline, MODEL_OUTPUT)
    print(f"Saved trained model to {MODEL_OUTPUT}")


if __name__ == "__main__":
    train()
