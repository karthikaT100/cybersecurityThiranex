import argparse
import re
from pathlib import Path

import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


DATA_PATH = Path(__file__).parent / "data" / "emails.csv"
LABELS = ["legitimate", "phishing"]
SUSPICIOUS_KEYWORDS = (
    "account suspended",
    "act now",
    "click here",
    "confirm your account",
    "free gift",
    "limited time",
    "password",
    "prize",
    "security alert",
    "verify your account",
)
URL_PATTERN = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)


def extract_features(email_text: str) -> dict[str, float]:
    """Extract simple signals often found in suspicious emails."""
    text = str(email_text)
    uppercase_letters = sum(character.isupper() for character in text)
    letters = sum(character.isalpha() for character in text)
    lowered_text = text.lower()

    return {
        "email_length": float(len(text)),
        "url_count": float(len(URL_PATTERN.findall(text))),
        "suspicious_keyword_count": float(
            sum(lowered_text.count(keyword) for keyword in SUSPICIOUS_KEYWORDS)
        ),
        "exclamation_count": float(text.count("!")),
        "uppercase_ratio": uppercase_letters / letters if letters else 0.0,
    }


def make_model() -> Pipeline:
    feature_columns = [
        "email_length",
        "url_count",
        "suspicious_keyword_count",
        "exclamation_count",
        "uppercase_ratio",
    ]
    features = ColumnTransformer(
        transformers=[
            ("message", TfidfVectorizer(ngram_range=(1, 2), max_features=10000), "text"),
            ("signals", StandardScaler(), feature_columns),
        ]
    )
    return Pipeline(
        steps=[
            ("features", features),
            ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )


def load_dataset() -> pd.DataFrame:
    if not DATA_PATH.is_file():
        raise FileNotFoundError(f"Training data not found: {DATA_PATH}")
    dataset = pd.read_csv(DATA_PATH)
    required_columns = {"text", "label"}
    if not required_columns.issubset(dataset.columns):
        raise ValueError("Dataset must contain 'text' and 'label' columns.")
    if dataset[list(required_columns)].isnull().any().any():
        raise ValueError("Dataset contains empty text or label values.")
    dataset["label"] = dataset["label"].str.strip().str.lower()
    if not set(dataset["label"]).issubset(LABELS):
        raise ValueError(f"Labels must be one of: {', '.join(LABELS)}.")
    if dataset["label"].nunique() != 2 or dataset["label"].value_counts().min() < 2:
        raise ValueError("Dataset needs at least two examples for each label.")

    signals = pd.DataFrame(dataset["text"].map(extract_features).tolist())
    return pd.concat([dataset[["text", "label"]], signals], axis=1)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train and evaluate a phishing email detector."
    )
    parser.add_argument(
        "--email",
        help="Email text to classify after evaluating the model.",
    )
    args = parser.parse_args()

    dataset = load_dataset()
    train_data, test_data = train_test_split(
        dataset,
        test_size=0.25,
        random_state=42,
        stratify=dataset["label"],
    )
    feature_columns = [
        "email_length",
        "url_count",
        "suspicious_keyword_count",
        "exclamation_count",
        "uppercase_ratio",
    ]
    model = make_model()
    model.fit(train_data[["text", *feature_columns]], train_data["label"])

    predictions = model.predict(test_data[["text", *feature_columns]])
    print(f"Test accuracy: {accuracy_score(test_data['label'], predictions):.2%}")
    print("\nClassification report:")
    print(
        classification_report(
            test_data["label"],
            predictions,
            labels=LABELS,
            zero_division=0,
        )
    )
    print("Confusion matrix (rows = actual, columns = predicted):")
    print(f"Labels: {LABELS}")
    print(confusion_matrix(test_data["label"], predictions, labels=LABELS))

    if args.email:
        email_features = extract_features(args.email)
        sample = pd.DataFrame([{"text": args.email, **email_features}])
        prediction = model.predict(sample)[0]
        probabilities = dict(zip(model.classes_, model.predict_proba(sample)[0]))
        print(f"\nPrediction: {prediction}")
        print(f"Phishing probability: {probabilities['phishing']:.2%}")


if __name__ == "__main__":
    main()
