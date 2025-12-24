# 🛡️ ML-Based WAF (Web Application Firewall)

A machine learning-based threat detector that distinguishes between **Malicious Attacks** (SQLi, XSS, Command Injection) and **Normal Traffic**.

Unlike standard WAFs that rely on simple keyword matching (which blocks legitimate users), this model uses **Context-Aware Detection** trained on **Hard Negatives**.  
It learns that `UNION SELECT` is bad, but `union@gmail.com` is safe.

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

---

### 2. Train the Model

This reads the generated data, trains a **Random Forest Classifier** using **TF-IDF vectorization**, and saves the detection engine to `waf_model.pkl`.

```bash
python train_model.py
```

---

### 4. Run the Dashboard

Launch the interactive web interface to test the model in real time.

```bash
streamlit run app.py
```

---

## 🧪 Test Examples (Context-Awareness)

Use these examples to verify that the model understands **context**, not just keywords.

---

### 1. SQL Injection

The model looks for **logic manipulation**, not just the word `union`.

| Type         | Payload / Request                         | Expected Result |
| ------------ | ----------------------------------------- | --------------- |
| 🚨 Malicious | `' OR 1=1 --`                             | BLOCKED         |
| 🚨 Malicious | `UN&%ION SELECT 1`                        | BLOCKED         |
| ✅ Normal    | `Let's union our teams for this project.` | ALLOWED         |
| ✅ Normal    | `contact-union@gmail.com`                 | ALLOWED         |

---

### 2. Cross-Site Scripting (XSS)

The model distinguishes between **executable code** and normal English usage.

| Type         | Payload / Request                         | Expected Result |
| ------------ | ----------------------------------------- | --------------- |
| 🚨 Malicious | `<script>alert('Hacked')</script>`        | BLOCKED         |
| 🚨 Malicious | `<scasdriptalert('hello')script>`         | BLOCKED         |
| ✅ Normal    | `This is the script alert message`        | ALLOWED         |
| ✅ Normal    | `I need to renew my prescription script.` | ALLOWED         |

---

### 3. Command Injection

The model distinguishes between **system commands** and **domains / usernames**.

| Type         | Payload / Request                     | Expected Result |
| ------------ | ------------------------------------- | --------------- |
| 🚨 Malicious | `; netsh firewall set opmode disable` | BLOCKED         |
| 🚨 Malicious | `&& cat /etc/passwd`                  | BLOCKED         |
| ✅ Normal    | `Visit our website at netsh.com`      | ALLOWED         |
| ✅ Normal    | `My username is netcat_cd@123`        | ALLOWED         |
| ✅ Normal    | `I am netsh and this is my profile.`  | ALLOWED         |

---

## 📂 Project Structure

- **generate_payload_data.py**  
  The data engine. Creates `malicious.txt` (attack payloads) and `normal.txt` (includes hard negatives like `netsh.com`).

- **train_model.py**  
  The brain. Vectorizes text (Character N-Grams / TF-IDF) and trains the Random Forest model.

- **app.py**  
  The face. A Streamlit dashboard to interact with the trained model.

- **data_collection/**  
  Raw source files for payloads.

- **output_data/**  
  Generated datasets used for training.

- **waf_model.pkl**  
  The saved machine learning model (generated after training).

---

## 🛠️ Configuration

You can adjust **Hard Negative generation** in `generate_payload_data.py` inside the `generate_hard_negative()` function to add more business-specific logic  
(e.g., company names, product names, or domains that look like attacks but are legitimate).

---

## 📄 License

MIT License
