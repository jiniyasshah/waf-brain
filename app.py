import streamlit as st
import joblib
import os
import pandas as pd
import json
import urllib.parse
import re

# --- Configuration ---
MODEL_PATH = "waf_model.pkl"

st.set_page_config(page_title="Cyber Threat Classifier", page_icon="🛡️", layout="wide")

# --- Load Model ---
@st.cache_resource
def load_model():
    if not os.path.exists(MODEL_PATH):
        return None
    return joblib.load(MODEL_PATH)

model = load_model()

# --- Helper: Master Preprocessor (Must match train_model.py) ---
def master_preprocess(text):
    """
    Standardizes text to ensure Inference Data matches Training Data.
    1. Recursive URL Decode
    2. Lowercase 
    3. Space Canonicalization
    """
    if not isinstance(text, str) or not text:
        return ""
    
    # A. Recursive Decode
    decoded = text
    for _ in range(3):
        try:
            temp = urllib.parse.unquote(decoded)
            if temp == decoded: break
            decoded = temp
        except: break
    
    # B. Lowercase
    decoded = decoded.lower()
    
    # C. Space Canonicalization
    decoded = re.sub(r'\s+', ' ', decoded).strip()
    
    return decoded

# --- Helper: Request Parser (Hybrid Engine + Bypass Fixes) ---
def parse_http_request(request_text):
    """
    Parses raw HTTP text into inspectable components.
    Includes:
    1. Raw Query Inspection (prevents && bypass)
    2. Path Segmentation (catches attacks in URL path)
    3. Header Whitelisting
    4. JSON/Form Parsing
    """
    components = {}
    
    # 0. Global Raw Context (normalized)
    components["Full Raw Request"] = master_preprocess(request_text)

    try:
        # Split Headers and Body
        parts = request_text.split('\n\n', 1)
        if len(parts) == 1:
            parts = request_text.split('\r\n\r\n', 1) 
        
        header_block = parts[0].strip()
        body_block = parts[1].strip() if len(parts) > 1 else ""

        # A. Parse Request Line
        lines = header_block.split('\n')
        if len(lines) > 0:
            request_line = lines[0] # e.g. POST /api/v1/login HTTP/1.1
            
            if " " in request_line:
                parts_ln = request_line.split(" ")
                if len(parts_ln) >= 2:
                    full_path = parts_ln[1]
                    
                    # Parse URL
                    parsed_url = urllib.parse.urlparse(full_path)
                    
                    # 1. Raw Query (Critical for bypasses like '&&')
                    if parsed_url.query:
                         components["URL Raw Query"] = master_preprocess(parsed_url.query)

                    # 2. URL Path Segments
                    path_segments = parsed_url.path.strip("/").split("/")
                    for i, segment in enumerate(path_segments):
                        if segment: 
                            components[f"URL Path Segment {i+1}"] = master_preprocess(segment)

                    # 3. URL Parameters
                    # keep_blank_values=True ensures we catch flags like '?admin'
                    query_params = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
                    for k, values in query_params.items():
                        for v in values:
                            components[f"URL Param: {k}"] = master_preprocess(v)
            
            # B. Parse Headers (Whitelist Logic)
            safe_headers = {
                'host', 'content-length', 'connection', 'date', 
                'upgrade-insecure-requests', 'accept-encoding', 'accept-language',
                'content-type', 'cache-control', 'origin', 'accept', 'cookie'
            }
            
            for line in lines[1:]:
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip()
                    val = val.strip()
                    
                    # Only inspect headers NOT in the safe list
                    if key.lower() not in safe_headers:
                        components[f"Header: {key}"] = master_preprocess(val)

        # C. Parse Body (JSON + Form Support)
        if body_block:
            # Try JSON first
            try:
                json_data = json.loads(body_block)
                if isinstance(json_data, dict):
                    # Flatten JSON
                    def inspect_json(data, prefix="Body"):
                        for k, v in data.items():
                            if isinstance(v, dict):
                                inspect_json(v, prefix=f"{prefix}.{k}")
                            elif isinstance(v, list):
                                for item in v:
                                    if isinstance(item, (str, int, float)):
                                        components[f"{prefix}: {k}[]"] = master_preprocess(str(item))
                            else:
                                components[f"{prefix}: {k}"] = master_preprocess(str(v))
                    inspect_json(json_data)
            except json.JSONDecodeError:
                # Fallback to Form Data
                form_data = urllib.parse.parse_qs(body_block, keep_blank_values=True)
                if form_data:
                    for k, values in form_data.items():
                        for v in values:
                            components[f"Body Form: {k}"] = master_preprocess(v)
                else:
                    # Last Resort: Raw Body
                    components["Body (Raw)"] = master_preprocess(body_block)

    except Exception as e:
        pass

    return components

# --- UI Layout ---
st.title("🛡️ WAF Deep Inspector")
st.markdown("Paste a raw HTTP request. The system will dissect headers, parameters, and body to find hidden threats.")

if model is None:
    st.error(f"❌ Model file `{MODEL_PATH}` not found!")
    st.info("Please run `python train_model.py` first.")
else:
    # Sidebar
    with st.sidebar:
        st.header("⚙️ Inspector Status")
        st.success("Engine Online")
        st.write("Target Classes:")
        for cls in model.classes_:
            st.code(cls, language="text")

    # Input
    input_text = st.text_area(
        "Paste Raw HTTP Request:", 
        height=250, 
        placeholder="POST /login HTTP/1.1\nHost: example.com\nUser-Agent: malicious_script\n\nuser=admin' OR 1=1 --"
    )

    if st.button("🔍 Deep Inspect Request", type="primary"):
        if not input_text.strip():
            st.warning("⚠️ Input is empty.")
        else:
            # 1. Parse the Request
            inspectable_items = parse_http_request(input_text)
            
            # 2. Analyze Each Component (With Heuristics)
            results = []
            has_malicious = False
            
            # Heuristic: Symbols that strongly suggest an attack
            suspicious_chars = {"'", '"', "<", ">", ";", "--", "(", ")", "$", "`"}
            
            for source, content in inspectable_items.items():
                if not content.strip(): 
                    continue
                
                # --- FILTER 1: Skip Short/Safe Values ---
                # logic: If it's short (<5 chars) AND purely alphanumeric (v2, web, 200), skip it.
                is_short = len(content) < 5
                # Remove dots to check for versions like 4.2
                is_alphanum = content.replace('.', '').isalnum()
                
                if is_short and is_alphanum:
                    results.append({
                        "Source": source,
                        "Content": content,
                        "Status": "Normal",
                        "Confidence": 1.0,
                        "IsThreat": False
                    })
                    continue

                # --- PREDICTION ---
                pred = model.predict([content])[0]
                probs = model.predict_proba([content])[0]
                conf = probs[list(model.classes_).index(pred)]
                
                # --- FILTER 2: Confidence Threshold ---
                has_suspicious_char = any(c in content for c in suspicious_chars)
                
                # If model says Malicious but confidence is low (e.g. < 65%) AND no scary chars, override.
                if pred != "Normal":
                    if conf < 0.65 and not has_suspicious_char:
                        pred = "Normal"
                        conf = 1.0 - conf # Flip confidence score
                
                is_threat = pred != "Normal"
                if is_threat: has_malicious = True
                
                results.append({
                    "Source": source,
                    "Content": content if len(content) < 80 else content[:80] + "...",
                    "Status": pred,
                    "Confidence": conf,
                    "IsThreat": is_threat
                })

            st.divider()

            # 3. Global Status
            if has_malicious:
                st.error("### 🚨 BLOCKED: Malicious Content Detected")
            else:
                st.success("### ✅ ALLOWED: Request appears safe")

            # 4. Detailed Breakdown Table
            st.subheader("📝 Component Analysis")
            
            df = pd.DataFrame(results)
            
            if not df.empty:
                # A. Apply style to the FULL dataframe first (Uses Transparents for Dark Mode)
                def highlight_threat(row):
                    if row.IsThreat:
                        # Red tint (20% opacity)
                        return ['background-color: rgba(255, 75, 75, 0.2)'] * len(row)
                    else:
                        # Green tint (10% opacity)
                        return ['background-color: rgba(40, 167, 69, 0.1)'] * len(row)

                styler = df.style.apply(highlight_threat, axis=1)
                
                # B. Hide internal logic column
                styler.hide(axis="columns", subset=["IsThreat"])
                
                # C. Render with column configs
                st.dataframe(
                    styler,
                    width='stretch', 
                    column_config={
                        "Source": st.column_config.TextColumn("Source", width="medium"),
                        "Content": st.column_config.TextColumn("Content", width="large"),
                        "Status": st.column_config.TextColumn("Status", width="small"),
                        "Confidence": st.column_config.ProgressColumn(
                            "Confidence", 
                            format="%.2f", 
                            min_value=0, 
                            max_value=1
                        ),
                    }
                )
            
            # 5. Visual Probability
            if results:
                # Find the most relevant component to chart (Threat first, else the first item)
                threat_components = [r for r in results if r['IsThreat']]
                target_component = threat_components[0] if threat_components else results[0]
                
                st.caption(f"Probability Distribution for: **{target_component['Source']}**")
                
                # Re-run proba to get the clean array for charting
                final_probs = model.predict_proba([inspectable_items[target_component['Source']]])[0]
                chart_df = pd.DataFrame(final_probs, index=model.classes_, columns=["Probability"])
                
                st.bar_chart(chart_df)