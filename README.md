# Phishing Email Detection

A small Scikit-learn project that classifies email text as `phishing` or
`legitimate`. It combines TF-IDF word and phrase features with simple signals:
message length, URL count, suspicious keyword count, exclamation count, and
uppercase-letter ratio.

## Run

```powershell
python -m pip install -r requirements.txt
python phishing_detector.py
python phishing_detector.py --email "Urgent: verify your account at http://example.com"
```

The script uses a stratified 75/25 train/test split, then prints test accuracy,
a classification report, and a confusion matrix. `data/emails.csv` is a small,
synthetic demonstration dataset; its metrics are for demonstrating the workflow
only and do not indicate real-world performance. Replace it with a larger,
representative, appropriately labeled dataset before practical use.
