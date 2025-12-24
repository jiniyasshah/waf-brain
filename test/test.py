import streamlit as st
import os
import glob
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

# --- 1. Load & Train (Dynamic Multi-Class) ---
@st.cache_resource
def build_model():
    """
    Scans 'data/normal/' and 'data/malicious/' folders.
    Uses filenames in 'malicious/' as class labels.
    """
    X = [] # The request text
    y = [] # The label (e.g., "Normal", "SQL-Injection", "XSS")
    
    # Paths
    normal_dir = os.path.join("data", "normal")
    malicious_dir = os.path.join("data", "malicious")

    # A. Load Normal Data (Label = "Normal")
    if os.path.exists(normal_dir):
        # Read ALL .txt files in normal folder
        for filepath in glob.glob(os.path.join(normal_dir, "*.txt")):
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    # Split by double newline (\n\n)
                    requests = [r.strip() for r in f.read().split("\n\n") if r.strip()]
                    X.extend(requests)
                    y.extend(["Normal"] * len(requests))
            except Exception as e:
                st.warning(f"Skipped {filepath}: {e}")

    # B. Load Malicious Data (Label = Filename without .txt)
    if os.path.exists(malicious_dir):
        # Read ALL .txt files in malicious folder
        for filepath in glob.glob(os.path.join(malicious_dir, "*.txt")):
            # Get filename "XSS.txt" -> "XSS"
            filename = os.path.basename(filepath)
            label = os.path.splitext(filename)[0] 
            
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    requests = [r.strip() for r in f.read().split("\n\n") if r.strip()]
                    X.extend(requests)
                    y.extend([label] * len(requests))
            except Exception as e:
                st.warning(f"Skipped {filepath}: {e}")

    # Validation
    if len(X) == 0:
        return None

    # C. Build Pipeline
    # class_weight='balanced' is CRITICAL here. 
    # It ensures that if you have 10,000 Normal reqs and only 500 XSS reqs, 
    # the model doesn't just ignore XSS.
    model = make_pipeline(
        TfidfVectorizer(analyzer='char', ngram_range=(2, 4)), 
        LogisticRegression(class_weight='balanced', max_iter=1000)
    )
    
    # Train
    model.fit(X, y)
    return model

# --- 2. The Interface ---
st.set_page_config(page_title="Cyber Threat Classifier", page_icon="🛡️", layout="wide")

st.title("🛡️ Multi-Class Threat Detector")
st.markdown("""
This model dynamically learns from the files in your `data/` folder.
* **Normal Traffic:** Loaded from `data/normal/*.txt`
* **Attack Signatures:** Learned from `data/malicious/[AttackName].txt`
""")

# Load Model
with st.spinner("Training model on current datasets..."):
    model = build_model()

if model is None:
    st.error("❌ No data found! Please create 'data/normal' and 'data/malicious' folders and add .txt files.")
else:
    # Show active classes
    classes = model.classes_
    st.success(f"✅ Model Trained. Active Classes: {', '.join(classes)}")

    # Input Area
    input_text = st.text_area(
        "Paste HTTP Request:", 
        height=200, 
        placeholder="GET /search?q=<script>alert(1)</script> HTTP/1.1..."
    )

    if st.button("Analyze Request"):
        if not input_text.strip():
            st.warning("Please paste a request first.")
        else:
            # Predict
            prediction = model.predict([input_text])[0]
            
            # Get probabilities for all classes
            probs = model.predict_proba([input_text])[0]
            
            # Find confidence of the predicted class
            # model.classes_ gives specific order like ['Normal', 'SQLi', 'XSS']
            # We map the prediction back to its index to find its probability score
            class_index = list(model.classes_).index(prediction)
            confidence = probs[class_index]

            st.divider()
            
            # Display Results
            col1, col2 = st.columns([2, 1])
            
            with col1:
                if prediction == "Normal":
                    st.success(f"✅ **NORMAL TRAFFIC**")
                    st.write("This request appears safe.")
                else:
                    st.error(f"🚨 **{prediction.upper()} DETECTED**")
                    st.write(f"This request matches patterns found in `{prediction}.txt`.")

            with col2:
                st.metric(label="Confidence", value=f"{confidence:.2%}")
                
            # Breakdown Chart (Optional but cool)
            st.caption("Probability Breakdown:")
            st.bar_chart(dict(zip(model.classes_, probs)))