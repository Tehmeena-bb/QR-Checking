from pathlib import Path

import joblib


class URLPredictor:
    def __init__(self, model_path: Path) -> None:
        if not model_path.is_file():
            raise FileNotFoundError(
                f"Trained model not found: {model_path}. "
                "Place logistic_tfidf_model.pkl in the project's models folder."
            )

        self.model = joblib.load(model_path)
        if not hasattr(self.model, "predict") or not hasattr(self.model, "predict_proba"):
            raise TypeError("The trained model must support predict() and predict_proba().")
        if 1 not in self.model.classes_:
            raise ValueError("The trained model does not contain phishing class label 1.")

    def analyze(self, url: str) -> dict:
        prediction = int(self.model.predict([url])[0])
        class_labels = list(self.model.classes_)
        probabilities = self.model.predict_proba([url])[0]
        phishing_probability = float(probabilities[class_labels.index(1)])

        if not 0 <= phishing_probability <= 1:
            raise ValueError("The model returned an invalid phishing probability.")

        return {
            "prediction": "phishing" if prediction == 1 else "safe",
            "phishing_probability": phishing_probability,
            "safe_probability": 1.0 - phishing_probability,
            "method": "TF-IDF + Logistic Regression",
        }
