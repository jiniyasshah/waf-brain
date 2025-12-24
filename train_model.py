import os
import glob
import joblib
import re
import urllib.parse
import warnings

# --- 1. Suppress Harmless Warnings ---
# Filter out the specific sklearn parallel warning
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn.utils.parallel")

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

# --- 2. Master Preprocessor (Unified Canonicalization) ---
def master_preprocess(text):
    """
    Standardizes text to ensure Training Data matches Inference Data.
    1. Recursive URL Decode
    2. Lowercase 
    3. Space Canonicalization (Tabs/Newlines -> Single Space)
    """
    if not isinstance(text, str) or not text:
        return ""
    
    # A. Recursive Decode (Up to 3 times)
    decoded = text
    for _ in range(3):
        try:
            temp = urllib.parse.unquote(decoded)
            if temp == decoded: break
            decoded = temp
        except: break
    
    # B. Lowercase
    decoded = decoded.lower()
    
    # C. Space Canonicalization (Replace \n, \t, "   " with " ")
    # This prevents bypasses using exotic whitespace
    decoded = re.sub(r'\s+', ' ', decoded).strip()
    
    return decoded

def load_data():
    """
    Scans 'data/normal/' and 'data/malicious/' folders.
    Returns X (requests) and y (labels).
    """
    X = []
    y = []
    
    normal_dir = os.path.join("data", "normal")
    malicious_dir = os.path.join("data", "malicious")

    print("📂 Loading Payload Data...")

    # 1. Load Normal Data
    if os.path.exists(normal_dir):
        files = glob.glob(os.path.join(normal_dir, "*.txt"))
        for filepath in files:
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    # Apply Master Preprocess to every line
                    lines = [master_preprocess(line) for line in f if line.strip()]
                    X.extend(lines)
                    y.extend(["Normal"] * len(lines))
            except Exception as e:
                print(f"   ⚠️ Skipped {filepath}: {e}")

    # 2. Load Malicious Data
    if os.path.exists(malicious_dir):
        files = glob.glob(os.path.join(malicious_dir, "*.txt"))
        for filepath in files:
            label = os.path.splitext(os.path.basename(filepath))[0]
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    # Apply Master Preprocess to every line
                    lines = [master_preprocess(line) for line in f if line.strip()]
                    X.extend(lines)
                    y.extend([label] * len(lines))
            except Exception as e:
                print(f"   ⚠️ Skipped {filepath}: {e}")

    return X, y

def train_and_save():
    # 1. Load Data
    X, y = load_data()
    
    if len(X) == 0:
        print("❌ Error: No data found in 'data/' folders.")
        return

    print(f"✅ Loaded {len(X)} total samples (Normalized).")

    # 2. Split Data
    print("✂️  Splitting data...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # 3. Build Pipeline
    # Analyzer='char' combined with our preprocessor makes this very robust
    print("⚙️  Training Random Forest (this may take a moment)...")
    model = make_pipeline(
        TfidfVectorizer(analyzer='char', ngram_range=(3, 5), min_df=2), 
        RandomForestClassifier(n_estimators=100, n_jobs=-1, class_weight='balanced')
    )
    
    model.fit(X_train, y_train)

    # 4. Evaluation
    print("\n" + "="*40)
    print("📊 MODEL PERFORMANCE")
    print("="*40)
    
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"✅ Accuracy: {acc:.4f} ({acc*100:.2f}%)\n")
    print(classification_report(y_test, y_pred))

    # 5. Save Model
    joblib.dump(model, "waf_model.pkl")
    print("💾 Model saved to 'waf_model.pkl'")

if __name__ == "__main__":
    train_and_save()